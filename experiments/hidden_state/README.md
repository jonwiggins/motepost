# Pass a hidden state between two local models

This experiment asks a small question. Can a second model predict the next token from an encrypted intermediate state without receiving the prompt?

The two Python processes use the [portable v1 client](../../clients/motepost_portable.py) with the cryptography backend. A fresh identity in each process pins the other over a private local pipe. The request contains a single little-endian float32 tensor and the fixed fallback “Hidden state from the agreed model and layer.” The receiver never receives the input text, token IDs, answer choices or labels through that interface. Its signed reply contains its unrestricted top token, a normalized readout for scoring, and the request’s signed ID.

Use synthetic examples only. A state can reveal details about the prompt. Both local processes run as the same user and share the filesystem. This separates computation without providing a security boundary. The public key exchange relies on the parent process starting the expected child. Neither endpoint runs commands from messages.

## Run it

From this directory, use Python 3.11–3.13 and [uv](https://docs.astral.sh/uv/). The first command downloads open weights, model configuration and a tokenizer from Hugging Face using pinned revisions and SHA-256 digests. Allow about 545 MB for these files, plus the Python environment. The next command installs the pinned direct dependencies and runs synthetic tests. There is no Go, LM Studio, GPU, API key or relay requirement.

```sh
uv run --python 3.12 weights.py
uv run --python 3.12 run.py test
uv run --offline --python 3.12 run.py demo
uv run --offline --python 3.12 run.py demo --mapped
uv run --offline --python 3.12 run.py benchmark > my-results.json
```

The demo uses the synthetic prefix `A red car. A red`. The receiver predicts one token. The sender checks the signature and reply ID, reconstructs scores from the returned vector and checks the receiver's top token. The host separately runs an uninterrupted text baseline. The command emits JSON. The input prompt stays on the sender side of the exchange. Keep sensitive data out of command-line arguments.

Use `--prompt "One dark door. One dark"` after `demo` for another example. Prompts must encode to 1–64 tokens. For the same-model demo alone, use `weights.py --small-only`. Use `weights.py --check` to verify local data without downloading it. Both scripts respect `MOTEPOST_MODELS`, which defaults to `~/.cache/motepost/hidden`. Pass `--cache PATH` before the subcommand to override it. The benchmark takes a few minutes on a laptop CPU.

A fitted adapter can be reused. The fit command creates a new file and refuses to overwrite an existing one. Use a trusted local file. Only the host may select it.

```sh
uv run --offline --python 3.12 run.py fit /path/to/new-bridge.safetensors
uv run --offline --python 3.12 run.py demo --adapter /path/to/new-bridge.safetensors
```

## Observed results

On an Apple M1 Max CPU with Python 3.12.12 and PyTorch 2.9.1, the same-model handoff reproduced **384 of 384** uninterrupted predictions. The maximum absolute difference over all 50,304 next-token scores per example was zero. Matching the model is distinct from getting the task right.

| Condition | Correct unrestricted | Correct among eight |
| --- | ---: | ---: |
| 70M reading text | 335 / 384 | 373 / 384 |
| 70M resuming the exact split | 335 / 384 | 373 / 384 |
| 160M reading text | 308 / 384 | 357 / 384 |
| 160M with its own final-position state | 309 / 384 | 356 / 384 |
| **70M → 160M learned map** | **138 / 384** | **333 / 384** |
| Shuffled calibration pairs | 0 / 384 | 42 / 384 |
| Constant mean state | 0 / 384 | 48 / 384 |
| Other example in the same set | 6 / 2,688 | 51 / 2,688 |

The learned map recovered useful ranking information. It was unreliable for unconstrained prediction. In particular, unrestricted accuracy fell from 133/192 for familiar nouns to **5/192** for nouns withheld from calibration. With eight choices the corresponding counts were 179/192 and 154/192. The model with its own one-token state performed close to its full-text baseline, so discarding the previous positions alone does not explain the gap.

The harder two-fact test held the text fixed and changed which key was queried. The mapped result got both answers right on 15/64 pairs with the full vocabulary and 34/64 among eight. Full text at the receiver scored 35/64 and 37/64 respectively. These are synthetic repetition and retrieval tasks. No general semantic language was established.

One mapped request contained 2,048 raw bytes and occupied 4,591 encrypted packet bytes. The mean exact request was 39,862 bytes. A text packet was only 836 bytes. The replies included extra data for scoring. All comparisons use the same MotePost v1 format.

To see a failure and the effect of a restricted choice set in one run, try the following.

```sh
uv run --offline --python 3.12 run.py demo --mapped \
  --prompt "One small cake. One small" \
  --choices shoe nose cake lake bone hat glass milk
```

In this run the receiver's unrestricted prediction was “square”. The host ranked “cake” highest among the eight specified nouns. The text baseline predicted “cake”. The host applies the choices after verifying the reply. They are never sent to the receiver.

## What crosses the pipe

| Operation | Sender | Receiver |
| --- | --- | --- |
| Exact split | [Pythia 70M](https://huggingface.co/EleutherAI/pythia-70m) sends all positions after block 3 of 6, each 512 floats. | A second 70M process executes blocks 4–6, final normalization and its vocabulary head. |
| Learned transfer | The 70M sender sends only the final position after block 5, exactly 512 floats. | A local linear map converts that row to 768 coordinates. [Pythia 160M](https://huggingface.co/EleutherAI/pythia-160m) executes block 12 as a new length-one sequence, normalizes and scores its vocabulary. |

Block numbers start at one. The receiver discards its input embedding table and preceding blocks before handling mail. Every message has a locally expected space name including checkpoint revision, layer, precision and position selection. A wrong profile, sender, length, shape or non-finite state fails before inference. Keys, replay records and temporary adapters live only for the run. Only explicit `fit` persists a learned map. The default benchmark saves no prompts, activations, identities or packets.

Both checkpoints are pretrained and frozen, with the same tokenizer. Only the bridge learns. Using seed 943, it sees 160 streams of 20 tokens and 400 repeated sequences of 8 tokens, totaling 6,400 aligned positions. Each row pairs a sender residual after block 5 with the corresponding receiver residual after block 11. A centered ridge fit uses a penalty of 0.01 times the mean diagonal of the input Gram matrix. The solver runs in float64 and stores the parameters in float32. Calibration uses no task labels. Layer choices were informed by a separate pilot on synthetic copy prompts. The benchmark holds out the final prompt strings, with a check for exact overlap. It tests similar patterns, so it cannot establish general language transfer.

This tests **one next token**. The one-vector condition lacks the earlier attention context. Generating a continuing stream would require additional state or repeated computation. Passing a vector also costs more bytes than sending text for these short examples.

## Evaluation

Each of the 48 matched sets has eight possible single-token answers. Within a set the prompts have the same length and end token. The copy and delayed-copy prompts vary only the answer noun. The first 256 prompts ask for a repeated word either immediately or after an unrelated fact. For 64 further pairs, each prompt contains two different answers from the same choice set. The query selects the first or second fact. The paired score requires both queries to be right.

“Familiar” nouns occurred during adapter fitting. “Novel” nouns were absent from that fit. Both models may have learned them in pretraining. Counts share nouns and templates. Treat them as descriptive measurements, with no claim of independent samples.

- **Free** counts correct top predictions over the full vocabulary. **Among eight** counts correct predictions after the evaluator restricts the same scores to eight words. Only the evaluator knows that list.
- **Exact** is checked against the smaller model's uninterrupted logits. **Mapped** is compared with the larger model's full-text baseline. **Native last** uses the larger model's own block-11 final position as the sole input to block 12.
- **Shuffled fit** breaks the calibration pairing before fitting. **Mean** feeds the same average target state to the last block locally. **Swapped** re-scores each transferred prediction against all seven alternative inputs within its set. Its trial count is seven times larger. Those comparisons reuse the original messages.
- The [JSON results](results.json) include agreement with the corresponding text baseline, mean log probability of the correct word, and mean KL divergence in nats from text to each prediction. Packet sizes count ASCII packet bytes and exclude framing. Reply sizes include the readout used for evaluation.
