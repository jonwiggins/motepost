# /// script
# requires-python = ">=3.11,<3.14"
# dependencies = [
#   "cryptography==51.0.1",
#   "numpy==2.3.5",
#   "safetensors==0.7.0",
#   "tokenizers==0.22.1",
#   "torch==2.9.1",
#   "transformers==4.57.3",
# ]
# [[tool.uv.index]]
# name = "cpu"
# url = "https://download.pytorch.org/whl/cpu"
# explicit = true
# [tool.uv.sources]
# torch = [{ index = "cpu", marker = "sys_platform != 'darwin'" }]
# ///
"""Run a local next-token experiment with two MotePost peers. Synthetic prompts only."""

import argparse
import json
import os
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
os.environ["MOTEPOST_BACKEND"] = "cryptography"

from networks import LARGE, SMALL, SOURCE, SPLIT, TARGET, load, prefix, tokenizer, tokens
from weights import DEFAULT, REVISIONS
from fit import fit, save
from channel import Channel
from evaluate import benchmark, handoff
from wire import MAX_ROWS

import torch


def choose(tok, logits, words):
    ids = [tokens(tok, " " + w) for w in words]
    if (len(words) != 8 or any(len(x) != 1 for x in ids)
            or len({x[0] for x in ids}) != 8):
        raise ValueError("Choose eight distinct single-token words without a leading space")
    return words[logits[0, [x[0] for x in ids]].argmax().item()]


def demo(root, tok, small, args, adapter):
    prompt = args.prompt
    ids = tokens(tok, prompt)
    if not 1 <= len(ids) <= MAX_ROWS:
        raise ValueError(f"Expected 1 to {MAX_ROWS} tokens")
    x = torch.tensor([ids])
    mapped = adapter is not None
    target = load(root, LARGE) if mapped else small
    state = prefix(small, x, SOURCE if mapped else SPLIT)[0]
    if mapped:
        state = state[-1:]
    with Channel(root, adapter) as peer:
        observed, sent, received = handoff(peer, target, state)
        text_bytes = len(peer.who.seal(peer.peer, {"text": prompt}, ttl=300))
    # Independent text baseline for scoring, run after the receiver exits.
    reference = target(x, use_cache=False, logits_to_keep=1).logits[:, 0]
    error = (observed - reference).abs().max().item()
    if not mapped and (error > 1e-4 or observed.argmax().item() != reference.argmax().item()):
        raise RuntimeError("Unexpected split-model mismatch")

    def prediction(logits):
        idx = logits.argmax().item()
        return {"token_id": idx, "token": tok.decode([idx], skip_special_tokens=False)}

    result = {
        "sender": SMALL, "receiver": LARGE if mapped else SMALL,
        "after_block": SOURCE if mapped else SPLIT,
        "resume_at_block": TARGET + 1 if mapped else SPLIT + 1,
        "shape": list(state.shape), "dtype": "float32",
        "prompt_tokens": len(ids), "receiver_prediction": prediction(observed),
        "text_baseline": prediction(reference),
        "max_abs_logit_error": error, "packet_bytes": sent, "reply_bytes": received,
        "text_packet_bytes": text_bytes, "verified_reply": True,
    }
    if args.choices:
        result["host_choice"] = choose(tok, observed, args.choices)
    return result


@torch.inference_mode()
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, default=DEFAULT)
    commands = parser.add_subparsers(dest="action", required=True)
    sample = commands.add_parser("demo", help="one verified exchange, with a full-text comparison")
    sample.add_argument("--prompt", default="A red car. A red")
    sample.add_argument("--choices", nargs=8, metavar="WORD",
                        help="also rank eight single-token words on the host after the reply")
    group = sample.add_mutually_exclusive_group()
    group.add_argument("--mapped", action="store_true", help="fit a bridge and send just the last state")
    group.add_argument("--adapter", type=Path, help="use a previously fitted trusted local bridge")
    train = commands.add_parser("fit", help="save a reusable local bridge to a new file")
    train.add_argument("destination", type=Path)
    commands.add_parser("benchmark", help="fit and compare both transfers and the negative controls")
    commands.add_parser("test", help="run offline checks with synthetic weights and disposable identities")
    args = parser.parse_args()
    if args.action == "test":
        import unittest
        suite = unittest.defaultTestLoader.discover(str(Path(__file__).resolve().parent))
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        if not result.wasSuccessful():
            raise SystemExit(1)
        return
    root = args.cache.resolve()
    tok, small = tokenizer(root), load(root, SMALL)
    with tempfile.TemporaryDirectory(prefix="motepost-hidden-") as directory:
        if args.action == "demo" and not args.mapped:
            result = demo(root, tok, small, args, args.adapter)
        else:
            large = load(root, LARGE)
            bridge, shuffled, n = fit(tok, small, large)
            path = Path(directory) / "bridge.safetensors"
            save(bridge, path)
            if args.action == "fit":
                with args.destination.open("xb") as out:
                    out.write(path.read_bytes())
                result = {"adapter": str(args.destination), "positions": n}
            elif args.action == "demo":
                del large
                result = demo(root, tok, small, args, path)
            else:
                result = benchmark(root, tok, small, large, path, bridge, shuffled)
                result.update(calibration_positions=n, revisions=REVISIONS,
                              torch_version=torch.__version__, format="motepost.hidden-eval/1")
    print(json.dumps(result, indent=2, allow_nan=False, sort_keys=True))


if __name__ == "__main__":
    main()
