"""Measure next-token continuation and a deliberately narrow cross-model task."""

from collections import defaultdict
from dataclasses import asdict, dataclass

import torch

from channel import Channel
from networks import SOURCE, SPLIT, TARGET, finish, prefix, project, remove_prefix, tokens
from tasks import cases, calibration


@dataclass
class Score:
    trials: int = 0
    free: int = 0
    among_eight: int = 0
    agrees_with_text: int = 0
    kl_nats: float = 0.0
    correct_logprob: float = 0.0

    def add(self, scores, oracle, answers):
        self.trials += len(answers)
        pred = scores.argmax(1)
        self.free += (pred == answers).sum().item()
        restricted = scores[:, answers].argmax(1)
        self.among_eight += (answers[restricted] == answers).sum().item()
        self.agrees_with_text += (pred == oracle.argmax(1)).sum().item()
        log_p = oracle.double().log_softmax(1)
        log_q = scores.double().log_softmax(1)
        self.kl_nats += (log_p.exp() * (log_p - log_q)).sum().item()
        self.correct_logprob += log_q.gather(1, answers[:, None]).sum().item()

    def report(self):
        result = asdict(self)
        for key in ("kl_nats", "correct_logprob"):
            result[key] = round(result[key] / self.trials, 5)
        return result


def dataset(tok):
    train = [tokens(tok, line)[:k] for lines, k in calibration() for line in lines]
    vocab = {i for row in train for i in row}
    for name, sentences, words in cases():
        rows = [tokens(tok, s) for s in sentences]
        choices = [tokens(tok, " " + w) for w in words]
        # These checks are independent of numerical model quality.
        if (len(set(words)) != 8 or len({len(row) for row in rows}) != 1
                or any(len(c) != 1 for c in choices)
                or any((c[0] in vocab) != name.startswith("familiar") for c in choices)):
            raise ValueError("Invalid lexical split")
        varying = [list(column) for column in zip(*rows) if len(set(column)) > 1]
        answers = [c[0] for c in choices]
        if name.endswith(("_first", "_second")):
            if (len(varying) != 2 or varying[int(name.endswith("_second"))] != answers
                    or any(set(v) != set(answers) for v in varying)
                    or any(a == b for a, b in zip(*varying))):
                raise ValueError("Invalid two-fact row")
        elif varying != [answers]:
            raise ValueError("Expected a single varying answer word")
        if len({r[-1] for r in rows}) != 1:
            raise ValueError("Expected identical endings")
        for row in rows:
            if any(row == seq[i:i + len(row)] for seq in train for i in range(len(seq) - len(row) + 1)):
                raise ValueError("Evaluation prompt present in calibration")
        yield name, sentences, torch.tensor(rows), torch.tensor(answers)


def handoff(link, model, state):
    final, predicted, request, reply = link.exchange(state)
    logits = model.embed_out(final)
    if not torch.isfinite(logits).all() or logits.argmax().item() != predicted:
        raise ValueError("Signed prediction inconsistent with receiver readout")
    return logits, request, reply


def benchmark(cache, tok, small, large, path, bridge, shuffled):
    metrics = defaultdict(lambda: defaultdict(Score))
    counts, sizes = defaultdict(int), defaultdict(int)
    max_error = 0.0
    rows = list(dataset(tok))
    # Make independent text predictions before discarding the larger model's
    # prefix. The child only receives a packet, never labels or token IDs.
    references = [large(ids, use_cache=False, logits_to_keep=1).logits[:, 0] for _, _, ids, _ in rows]
    native = [prefix(large, ids, TARGET)[:, -1:].clone() for _, _, ids, _ in rows]
    remove_prefix(large, TARGET)
    pairs = defaultdict(lambda: {"both_free": 0, "both_among_eight": 0})
    previous = {}
    pair_count = 0
    with Channel(cache) as same, Channel(cache, path) as mapped:
        for (name, prompts, ids, answers), reference, single in zip(rows, references, native, strict=True):
            # Same one-token computation when the target supplies its own state.
            native_scores = large.embed_out(finish(large, single))
            small_text, identical, translated, vectors = [], [], [], []
            for prompt, row in zip(prompts, ids, strict=True):
                x = row[None, :]
                baseline = small(x, use_cache=False, logits_to_keep=1).logits[:, 0]
                small_text.append(baseline)
                state = prefix(small, x, SPLIT)[0]
                result, sent, received = handoff(same, small, state)
                max_error = max(max_error, (result - baseline).abs().max().item())
                identical.append(result)
                sizes["exact"] += sent
                sizes["exact_reply"] += received

                vector = prefix(small, x, SOURCE)[0, -1:]
                vectors.append(vector)
                result, sent, received = handoff(mapped, large, vector)
                translated.append(result)
                sizes["mapped"] += sent
                sizes["mapped_reply"] += received
                sizes["plaintext"] += len(prompt.encode())
                sizes["text_packet"] += len(same.who.seal(same.peer, {"text": prompt}, ttl=300))
            raw, exact, learned = map(torch.cat, (small_text, identical, translated))
            mean = bridge["mean_y"].expand(len(prompts), 1, -1)
            wrong = project(torch.stack(vectors), shuffled)
            scores = {
                "small_text": (raw, raw),
                "exact": (exact, raw),
                "large_text": (reference, reference),
                "mapped": (learned, reference),
                "native_last": (native_scores, reference),
                "shuffled_fit": (large.embed_out(finish(large, wrong)), reference),
                "mean": (large.embed_out(finish(large, mean)), reference),
            }
            binding = name.endswith(("_first", "_second"))
            if binding:
                for label, (prediction, _) in scores.items():
                    free = prediction.argmax(1) == answers
                    chosen = answers[prediction[:, answers].argmax(1)] == answers
                    if name.endswith("_first"):
                        previous[label] = (free, chosen)
                    else:
                        first, restricted = previous.pop(label)
                        pairs[label]["both_free"] += (first & free).sum().item()
                        pairs[label]["both_among_eight"] += (restricted & chosen).sum().item()
                if name.endswith("_second"):
                    pair_count += len(prompts)
            # Re-score each genuine prediction against each of the seven
            # other answers in the same set. These are correlated controls.
            group_names = (name, "binding" if binding else "repeat", "all")
            for group in group_names:
                counts[group] += len(prompts)
                for label, (prediction, oracle) in scores.items():
                    metrics[group][label].add(prediction, oracle, answers)
                for shift in range(1, 8):
                    metrics[group]["swapped"].add(learned.roll(shift, 0), reference, answers)
    groups = {
        key: {"count": counts[key], **{label: s.report() for label, s in methods.items()}}
        for key, methods in metrics.items()
    }
    if max_error > 1e-4 or groups["all"]["exact"]["agrees_with_text"] != counts["all"]:
        raise RuntimeError(f"Exact handoff failed, max logit error {max_error}")
    return {
        "max_abs_logit_error": max_error,
        "mean_bytes": {k: round(v / counts["all"], 2) for k, v in sizes.items()},
        "groups": groups,
        "both_queries": {"pairs": pair_count, **pairs},
    }
