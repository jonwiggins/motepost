"""One ephemeral peer. The private pipe carries a public address, then v1 packets only."""

import argparse
import os
from pathlib import Path
import sys

# Run with -I. Import only this trusted checkout and the installed dependencies.
sys.path.insert(0, str(Path(__file__).resolve().parent))
os.environ["MOTEPOST_BACKEND"] = "cryptography"

from networks import EXACT, LARGE, LAST, SMALL, SPLIT, TARGET, finish, load, output_space, project, remove_prefix
from fit import read
from wire import mp, pack, unpack

import torch


@torch.inference_mode()
def serve(cache, pinned, adapter):
    params = read(adapter) if adapter is not None else None
    name = LARGE if params is not None else SMALL
    model = load(cache, name)
    remove_prefix(model, TARGET if params is not None else SPLIT)
    peer = mp.Identity.generate()
    print(peer.address, flush=True)
    while line := sys.stdin.buffer.readline(524289):
        if len(line) > 524288 or not line.endswith(b"\n"):
            raise ValueError("Invalid frame")
        msg = peer.open(pinned, line[:-1].decode("ascii"))
        if params is None:
            states = unpack(msg["body"], EXACT, 512)
        else:
            state = unpack(msg["body"], LAST, 512, rows=1)
            states = project(state, params)
        result = finish(model, states.unsqueeze(0))
        # The real receiver chooses freely over its entire vocabulary. The
        # evaluator can also reconstruct scores from this smaller readout.
        answer = pack(output_space(name), result)
        answer["data"] = {"next_token": model.embed_out(result).argmax().item()}
        answer["reply_to"] = msg["id"]
        print(peer.seal(pinned, answer, ttl=300), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cache", type=Path)
    parser.add_argument("sender")
    parser.add_argument("--adapter", type=Path)
    args = parser.parse_args()
    serve(args.cache, args.sender, args.adapter)
