"""Fit a linear bridge offline from paired, unlabeled activations."""

from pathlib import Path

from safetensors import safe_open
from safetensors.torch import save_file
import torch

from networks import DEST, LAST, SOURCE, TARGET, prefix, tokens

RIDGE = 0.01
SPEC = {"source": LAST, "target": DEST, "fit": "centered-ridge-v1"}


def solve(x, y):
    """Centered ridge with penalty relative to average coordinate energy."""
    x, y = x.double(), y.double()
    mx, my = x.mean(0), y.mean(0)
    x -= mx
    y -= my
    gram = x.T @ x
    gram.diagonal().add_(RIDGE * gram.diagonal().mean())
    w = torch.linalg.solve(gram, x.T @ y)
    return {"mean_x": mx.float(), "weight": w.float().contiguous(), "mean_y": my.float()}


def fit(tok, small, large):
    from tasks import SEED, calibration

    xs, ys = [], []
    for strings, n in calibration():
        ids = torch.tensor([tokens(tok, s)[:n] for s in strings])
        for batch in ids.split(32):
            xs.append(prefix(small, batch, SOURCE).flatten(0, 1))
            ys.append(prefix(large, batch, TARGET).flatten(0, 1))
    x, y = torch.cat(xs), torch.cat(ys)
    order = torch.randperm(len(x), generator=torch.Generator().manual_seed(SEED))
    return solve(x, y), solve(x, y[order]), len(x)


def save(params, path):
    save_file(params, str(path), metadata=SPEC)


def read(path):
    # Always a local path chosen by the host, never carried in a packet.
    shapes = {"mean_x": (512,), "weight": (512, 768), "mean_y": (768,)}
    if Path(path).stat().st_size > 2_000_000:
        raise ValueError("Oversized adapter")
    with safe_open(str(path), framework="pt", device="cpu") as f:
        if f.metadata() != SPEC or set(f.keys()) != set(shapes):
            raise ValueError("Unexpected local adapter")
        values = {key: f.get_tensor(key) for key in shapes}
    for key, value in values.items():
        if value.shape != shapes[key] or value.dtype != torch.float32 or not torch.isfinite(value).all():
            raise ValueError("Invalid adapter tensor")
    return values
