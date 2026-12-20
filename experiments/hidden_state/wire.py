"""One bounded, raw hidden-state matrix in a classic MotePost v1 body."""

import importlib.util
import json
import os
from pathlib import Path

import numpy as np
import torch


def _load_client():
    if os.environ.get("MOTEPOST_BACKEND") != "cryptography":
        raise RuntimeError("Set MOTEPOST_BACKEND=cryptography before running the experiment")
    path = Path(__file__).resolve().parents[2] / "clients" / "motepost_portable.py"
    spec = importlib.util.spec_from_file_location("_hidden_state_motepost", path)
    if path.resolve() != path or spec is None or spec.loader is None:
        raise ImportError("Expected the portable MotePost client in this checkout")
    client = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(client)
    if client.crypto_backend() != "cryptography":
        raise RuntimeError("This experiment requires the cryptography backend")
    return client


mp = _load_client()
FALLBACK = "Hidden state from the agreed model and layer."
MAX_ROWS = 64
MAX_ABS = 100_000


def _body(part):
    return {"text": FALLBACK, "parts": [part]}


def _profile(space, rows, width):
    """Bound the full compact body before copying a tensor or decoding its bytes."""
    if (type(space) is not str or not 1 <= len(space) <= 200
            or type(rows) is not int or not 1 <= rows <= MAX_ROWS
            or type(width) is not int or not 1 <= width <= mp.MAX_BODY // 4):
        raise ValueError("invalid hidden-state space or dimensions")
    meta = {"dtype": "float32", "shape": [rows, width], "space": space, "kind": "hidden_state"}
    empty = _body({"type": mp.TENSOR_TYPE, "meta": meta, "bytes": ""})
    # Valid space tags and unpadded base64url are both ASCII.
    size = (4 * (rows * width * 4) + 2) // 3
    if len(json.dumps(empty, separators=(",", ":"))) + size > mp.MAX_BODY:
        raise ValueError("hidden state exceeds the MotePost body limit")
    return meta, size


def _check_values(array):
    if not np.all(np.abs(array) <= MAX_ABS):
        raise ValueError("non-finite or out-of-range hidden state")


def pack(space: str, x: torch.Tensor) -> dict:
    """Detach a float32 matrix and encode dense row-major, little-endian values."""
    if (not isinstance(x, torch.Tensor) or x.dtype != torch.float32 or x.layout != torch.strided
            or x.is_nested or x.is_meta or x.ndim != 2):
        raise ValueError("expected a dense float32 matrix")
    meta, _ = _profile(space, *x.shape)
    array = x.detach().cpu().resolve_neg().contiguous().numpy()
    _check_values(array)
    try:
        part = mp.tensor_part("float32", meta["shape"], array.astype("<f4", copy=False).tobytes(),
                              space, {"kind": "hidden_state"})
    except mp.MotePostError as err:
        raise ValueError("invalid hidden-state tensor") from err
    return _body(part)


def unpack(body: dict, space: str, width: int, *, rows: int | None = None) -> torch.Tensor:
    """Read an authenticated body using only the profile selected by the receiver."""
    if (type(body) is not dict or body.keys() != {"text", "parts"} or body["text"] != FALLBACK
            or type(body["parts"]) is not list or len(body["parts"]) != 1):
        raise ValueError("expected one hidden state and the fixed fallback")
    part = body["parts"][0]
    if (type(part) is not dict or part.keys() != {"type", "meta", "bytes"}
            or part["type"] != mp.TENSOR_TYPE or type(part["meta"]) is not dict):
        raise ValueError("expected a tensor part")
    shape = part["meta"].get("shape")
    if (type(shape) is not list or len(shape) != 2 or any(type(n) is not int for n in shape)
            or (rows is not None and (type(rows) is not int or shape[0] != rows))):
        raise ValueError("unexpected hidden-state shape")
    meta, size = _profile(space, shape[0], width)
    if part["meta"] != meta or type(part["bytes"]) is not str or len(part["bytes"]) != size:
        raise ValueError("unexpected hidden-state profile or size")
    try:
        _, _, raw = mp.read_tensor(part)
    except mp.MotePostError as err:
        raise ValueError("invalid hidden-state bytes") from err
    array = np.frombuffer(raw, dtype="<f4").reshape(shape)
    _check_values(array)
    # Own writable, native-endian memory so Torch never aliases the immutable message.
    return torch.from_numpy(array.astype(np.float32, copy=True))
