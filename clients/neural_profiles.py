"""Exact, bounded tensor profiles for MotePost. Call unpack only after verifying the peer."""

import math
import re
import struct

if __package__:
    from .motepost import pack_part, unpack_part
else:
    from motepost import pack_part, unpack_part


TENSOR_TYPE = "application/vnd.motepost.tensor"
MAX_BYTES = 160 * 1024
_SPACE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@#+~=,;-]{0,199}")
_BASE64URL = re.compile(r"[A-Za-z0-9_-]+")
_KINDS = {"embedding", "hidden_state", "logits", "scores", "soft_prompt"}
_FORMAT = {"float16": "e", "float32": "f"}


class NegotiationError(ValueError):
    def __init__(self, code, message=None):
        super().__init__(message or code)
        self.code = code


def profile(obj):
    """Validate one exact layout and copy it, including the shape."""
    if type(obj) is not dict or obj.keys() != {"space", "kind", "dtype", "shape"}:
        raise NegotiationError("invalid_profile", "Expected space, kind, dtype and shape")
    space, kind, dtype, shape = obj["space"], obj["kind"], obj["dtype"], obj["shape"]
    if type(space) is not str or not _SPACE.fullmatch(space):
        raise NegotiationError("invalid_profile", "Invalid tensor space")
    if type(kind) is not str or kind not in _KINDS:
        raise NegotiationError("invalid_profile", "Unknown tensor kind")
    if type(dtype) is not str or dtype not in _FORMAT:
        raise NegotiationError("invalid_profile", "Expected float16 or float32")
    if type(shape) is not list or not 1 <= len(shape) <= 8:
        raise NegotiationError("invalid_profile", "Expected 1 to 8 dimensions")
    size = struct.calcsize("<" + _FORMAT[dtype])
    for dim in shape:
        if type(dim) is not int or not 1 <= dim <= MAX_BYTES // size:
            raise NegotiationError("invalid_profile", "Invalid dimensions or tensor over 160 KiB")
        size *= dim
    return dict(obj, shape=shape.copy())


def profiles(items):
    """Validate an ordered list of up to 16 distinct profiles."""
    if type(items) is not list or len(items) > 16:
        raise NegotiationError("invalid_profile", "Expected a list of at most 16 profiles")
    result = []
    for item in items:
        spec = profile(item)
        if spec in result:
            raise NegotiationError("invalid_profile", "Duplicate profile")
        result.append(spec)
    return result


def choose(send, receive):
    """Prefer the sender's first exact match. An empty intersection returns None."""
    send, receive = profiles(send), profiles(receive)
    return next((spec for spec in send if spec in receive), None)


def _layout(spec):
    count = math.prod(spec["shape"])
    return struct.Struct(f"<{count}{_FORMAT[spec['dtype']]}")


def pack(spec, values):
    """Encode a flat list or tuple in row-major order, rounded to the selected dtype."""
    spec = profile(spec)
    if type(values) not in (list, tuple) or len(values) != math.prod(spec["shape"]):
        raise NegotiationError("invalid_tensor", "Expected one flat value per element")
    try:
        if not all(type(v) in (int, float) and math.isfinite(v) for v in values):
            raise NegotiationError("invalid_tensor", "Expected finite numbers")
        raw = _layout(spec).pack(*values)
    except (struct.error, OverflowError):
        raise NegotiationError("invalid_tensor", "Value out of range for dtype") from None
    return pack_part(TENSOR_TYPE, raw, spec)


def unpack(part, allowed):
    """Check the local allowlist and byte budget before decoding any element."""
    if (
        type(part) is not dict
        or part.keys() != {"type", "meta", "bytes"}
        or part["type"] != TENSOR_TYPE
    ):
        raise NegotiationError("invalid_tensor", "Expected one binary tensor part")
    spec = profile(part["meta"])
    if spec not in profiles(allowed):
        raise NegotiationError("unsupported_profile", "Profile was not offered")
    layout = _layout(spec)
    # Unpadded base64url has exactly ceil(4 * byte_count / 3) characters.
    encoded = part["bytes"]
    if type(encoded) is not str or len(encoded) != (4 * layout.size + 2) // 3:
        raise NegotiationError("invalid_tensor", "Unexpected tensor length")
    if not _BASE64URL.fullmatch(encoded):
        raise NegotiationError("invalid_tensor", "Expected unpadded base64url")
    try:
        raw = unpack_part(part)  # Checks canonical base64url on both 0.2 and 0.3.
        values = layout.unpack(raw)
    except (ValueError, struct.error):
        raise NegotiationError("invalid_tensor", "Invalid tensor encoding") from None
    if not all(map(math.isfinite, values)):
        raise NegotiationError("invalid_tensor", "Expected finite numbers")
    return spec, list(values)
