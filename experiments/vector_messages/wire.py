"""Rows of vectors as one tensor part of a MotePost v1 body, read back only in a space the receiver holds."""
import importlib.util
import struct
from pathlib import Path


def _load_client():
    path = Path(__file__).resolve().parents[2] / "clients" / "motepost_portable.py"
    spec = importlib.util.spec_from_file_location("_vector_messages_motepost", path)
    if spec is None or spec.loader is None:
        raise ImportError("expected the portable MotePost client in this checkout")
    client = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(client)
    return client


mp = _load_client()
CODES = {"float16": "e", "float32": "f"}
MAX_ROWS = 4096


def rows_part(rows, space, kind="embedding", dtype="float16", **meta):
    """One part holding len(rows) vectors of equal width, row-major and little-endian."""
    width = len(rows[0])
    if any(len(row) != width for row in rows):
        raise ValueError("rows differ in width")
    flat = [x for row in rows for x in row]
    raw = struct.pack("<%d%s" % (len(flat), CODES[dtype]), *flat)
    return mp.tensor_part(dtype, [len(rows), width], raw, space, dict(meta, kind=kind))


def read_rows(part, space, width=None):
    """Vectors from a tensor part, or ValueError when it is not in `space`. Never guess a space."""
    try:
        dtype, shape, raw = mp.read_tensor(part)
    except mp.MotePostError as err:
        raise ValueError("not a valid tensor part") from err
    if (part["meta"].get("space") != space or dtype not in CODES or len(shape) != 2
            or not 1 <= shape[0] <= MAX_ROWS or (width is not None and shape[1] != width)):
        raise ValueError("a tensor in a space or layout this receiver does not hold")
    flat = struct.unpack("<%d%s" % (shape[0] * shape[1], CODES[dtype]), raw)
    return [list(flat[r * shape[1]:(r + 1) * shape[1]]) for r in range(shape[0])]
