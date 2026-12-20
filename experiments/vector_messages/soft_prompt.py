# /// script
# requires-python = ">=3.11,<3.14"
# dependencies = [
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
"""A message as learned vectors, read by a second process that holds the same open weights.

  uv run --python 3.12 soft_prompt.py fetch
  uv run --offline --python 3.12 soft_prompt.py demo --vectors 4

The sender optimises a few input-embedding vectors until the frozen model, reading them where
a document would stand, writes the message. It seals them as one tensor part. The receiver is
another interpreter with its own identity. It opens the packet, checks the space and the
digest of its weights, lets the model write, and seals what it read as its reply.
Synthetic or public text only: the vectors reveal the message to anyone with the weights.
"""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.request import urlopen

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
os.environ.update(HF_HUB_OFFLINE="1", HF_HUB_DISABLE_TELEMETRY="1", TOKENIZERS_PARALLELISM="false")

from wire import mp, read_rows, rows_part

NAME, REVISION = "Qwen/Qwen2.5-0.5B-Instruct", "7ae557604adf67be50417f59c2c2f167def9a775"
SPACE = "Qwen/Qwen2.5-0.5B-Instruct@7ae55760#input_embeds"
WIDTH, MAX_VECTORS = 896, 64
DEFAULT = Path(os.environ.get("MOTEPOST_MODELS", Path.home() / ".cache/motepost/soft-prompt"))
DIGESTS = {
    "config.json": "18e18afcaccafade98daf13a54092927904649e1dd4eba8299ab717d5d94ff45",
    "generation_config.json": "e558847a8b4402616f1273797b015104dc266fe4b520056fca88823ba8f8ebe6",
    "merges.txt": "599bab54075088774b1733fde865d5bd747cbcc7a547c5bc12610e874e26f5e3",
    "model.safetensors": "fdf756fa7fcbe7404d5c60e26bff1a0c8b8aa1f72ced49e7dd0210fe288fb7fe",
    "tokenizer.json": "c0382117ea329cdf097041132f6d735924b697924d6f6fc3945713e96ce87539",
    "tokenizer_config.json": "5b5d4f65d0acd3b2d56a35b56d374a36cbc1c8fa5cf3b3febbbfabf22f359583",
    "vocab.json": "ca10d7e9fb3ed18575dd1e277a2579c16d108e32f27439684afa0e10b1440910",
}
FALLBACK = "A soft prompt for the agreed open model. Without those weights, ask the sender for the words."
ASK = "\nRepeat the text above exactly."
MESSAGE = ("Finding F3. Mail that arrives during the last sleep before the deadline is not announced by that run. "
           "The loop sleeps no longer than the deadline, then checks the deadline before it scans, so it ends without looking. "
           "Suggested change: keep the capped sleep and scan once more at the deadline.")


def checkpoint(root, download=False):
    directory = root / REVISION
    for filename, digest in DIGESTS.items():
        target = directory / filename
        if download and not target.exists():
            directory.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(dir=directory) as tmp:
                staged = Path(tmp) / filename
                with urlopen("https://huggingface.co/%s/resolve/%s/%s" % (NAME, REVISION, filename), timeout=120) as reply, staged.open("wb") as out:
                    shutil.copyfileobj(reply, out)
                with staged.open("rb") as f:
                    if hashlib.file_digest(f, "sha256").hexdigest() != digest:
                        raise ValueError("unexpected SHA-256 for " + filename)
                os.link(staged, target)
        if not target.is_file():
            raise FileNotFoundError("missing %s: run the fetch command first" % filename)
        with target.open("rb") as f:
            if hashlib.file_digest(f, "sha256").hexdigest() != digest:
                raise ValueError("unexpected SHA-256 for " + filename)
    return directory


def load(root):
    import torch
    from transformers import AutoModelForCausalLM, AutoTokenizer
    torch.set_num_threads(4)
    path = str(checkpoint(root))
    tok = AutoTokenizer.from_pretrained(path, local_files_only=True)
    model = AutoModelForCausalLM.from_pretrained(path, local_files_only=True, use_safetensors=True, dtype=torch.float32).eval()
    return tok, model.requires_grad_(False)


def frame(tok, model, middle, question):
    """A user turn whose document is the vectors, then a question, then the start of the answer."""
    import torch
    embed = model.get_input_embeddings()
    head = torch.tensor([tok("<|im_start|>user\n").input_ids])
    tail = torch.tensor([tok(question + "<|im_end|>\n<|im_start|>assistant\n").input_ids])
    return torch.cat([embed(head), middle.unsqueeze(0), embed(tail)], dim=1)


def say(tok, model, embeds, limit=200):
    import torch
    end = tok.convert_tokens_to_ids("<|im_end|>")
    with torch.no_grad():
        out = model.generate(inputs_embeds=embeds, attention_mask=torch.ones(embeds.shape[:2], dtype=torch.long),
                             max_new_tokens=limit, do_sample=False, pad_token_id=tok.eos_token_id, eos_token_id=[tok.eos_token_id, end])
    return tok.decode(out[0], skip_special_tokens=True).strip()


def learn(tok, model, text, vectors, steps, rate=0.01):
    """Gradient descent on the vectors alone. The model stays frozen."""
    import torch
    import torch.nn.functional as F
    torch.manual_seed(0)
    embed = model.get_input_embeddings()
    ids = torch.tensor([tok(text).input_ids + [tok.convert_tokens_to_ids("<|im_end|>")]])
    answer = embed(ids)
    memory = torch.nn.Parameter(embed.weight.mean(0, keepdim=True).repeat(vectors, 1) + 0.02 * torch.randn(vectors, embed.weight.shape[1]))
    optimiser = torch.optim.AdamW([memory], lr=rate, betas=(0.9, 0.9), weight_decay=0.01)
    started = time.time()
    for step in range(1, steps + 1):
        prompt = frame(tok, model, memory, ASK)
        logits = model(inputs_embeds=torch.cat([prompt, answer[:, :-1]], dim=1)).logits[0, prompt.shape[1] - 1:]
        loss = F.cross_entropy(logits, ids[0])
        optimiser.zero_grad()
        loss.backward()
        optimiser.step()
        if int((logits.argmax(-1) == ids[0]).sum()) == ids.shape[1] and loss.item() < 0.02:
            break
    return memory.detach(), ids.shape[1], step, time.time() - started


def receive(root, pinned):
    """The second process. It gets an address on its command line and packets on its standard input."""
    import torch
    tok, model = load(root)
    me = mp.Identity.generate()
    print(me.address, flush=True)
    while line := sys.stdin.buffer.readline(mp.MAX_PACKET + 2):
        message = me.open(pinned, line.strip().decode("ascii"))
        body = message["body"]
        questions = (body.get("data") or {}).get("questions", [])
        if (body.get("text") != FALLBACK or len(body.get("parts", [])) != 1 or type(questions) is not list
                or len(questions) > 8 or any(type(q) is not str or len(q) > 400 for q in questions)):
            raise ValueError("unexpected request")
        part = body["parts"][0]
        rows = read_rows(part, SPACE, WIDTH)
        if len(rows) > MAX_VECTORS or part["meta"].get("weights_sha256") != DIGESTS["model.safetensors"]:
            raise ValueError("a soft prompt for other weights")
        memory = torch.tensor(rows, dtype=torch.float32)
        reply = {"text": say(tok, model, frame(tok, model, memory, ASK)), "reply_to": message["id"],
                 "data": {"answers": [say(tok, model, frame(tok, model, memory, "\n" + q), limit=40) for q in questions]}}
        print(me.seal(pinned, reply), flush=True)


def demo(root, args):
    tok, model = load(root)
    memory, tokens, steps, seconds = learn(tok, model, args.text, args.vectors, args.steps)
    me = mp.Identity.generate()
    part = rows_part(memory.tolist(), SPACE, kind="soft_prompt", dtype=args.dtype, weights_sha256=DIGESTS["model.safetensors"])
    child = subprocess.Popen([sys.executable, "-I", "-B", str(Path(__file__).resolve()), "--weights", str(root), "receive", me.address],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        peer = child.stdout.readline().decode("ascii").strip()
        if not mp.valid_address(peer):
            raise ValueError("the receiver did not start")
        body = {"text": FALLBACK, "parts": [part]}
        if args.question:
            body["data"] = {"questions": args.question}
        packet, signed = me.seal_id(peer, body)
        child.stdin.write(packet.encode("ascii") + b"\n")
        child.stdin.flush()
        reply = me.open(peer, child.stdout.readline().decode("ascii").strip())["body"]
    finally:
        child.stdin.close()
        child.wait(timeout=60)
    if reply.get("reply_to") != signed:
        raise ValueError("an answer to some other message")
    embed = model.get_input_embeddings()
    import torch
    words = embed(torch.tensor(tok(args.text).input_ids))
    result = {"format": "motepost.soft-prompt/1", "space": SPACE, "dtype": args.dtype, "vectors": args.vectors, "message_tokens": tokens,
              "message_bytes": len(args.text.encode()), "steps": steps, "seconds_to_learn": round(seconds, 1),
              "packet_bytes": len(packet), "same_words_as_text_packet_bytes": len(me.seal(peer, {"text": args.text})),
              "read_back_exactly": reply["text"] == args.text}
    if not result["read_back_exactly"]:
        result["read_back"] = reply["text"]
    if args.question:
        result["questions"] = [{"question": q, "from_the_vectors": a, "from_the_words": say(tok, model, frame(tok, model, words, "\n" + q), limit=40)}
                               for q, a in zip(args.question, reply["data"]["answers"])]
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--weights", type=Path, default=DEFAULT)
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("fetch", help="download the pinned open weights (about 1 GB) and verify each file")
    commands.add_parser("check", help="verify the local files, no network")
    run = commands.add_parser("demo", help="learn, send, read back")
    run.add_argument("--text", default=MESSAGE)
    run.add_argument("--vectors", type=int, default=4, choices=range(1, MAX_VECTORS + 1), metavar="K")
    run.add_argument("--steps", type=int, default=3000)
    run.add_argument("--dtype", choices=["float16", "float32"], default="float16")
    run.add_argument("--question", action="append", help="also ask the receiver this of the vectors, without decoding them first")
    child = commands.add_parser("receive")
    child.add_argument("sender")
    args = parser.parse_args()
    root = args.weights.resolve()
    if args.action in ("fetch", "check"):
        print(checkpoint(root, download=args.action == "fetch"))
    elif args.action == "receive":
        receive(root, args.sender)
    else:
        print(json.dumps(demo(root, args), indent=1))


if __name__ == "__main__":
    main()
