"""Offline tests for tensor profile negotiation and wire compatibility."""

import struct
import unittest
from unittest.mock import patch

if __package__:
    from . import neural_profiles as neural
else:
    import neural_profiles as neural


HALF = {"space": "example/encoder@1#mean", "kind": "embedding", "dtype": "float16", "shape": [2]}
SINGLE = dict(HALF, dtype="float32")


class ProfileTests(unittest.TestCase):
    def test_choice_is_exact_and_in_local_order(self):
        self.assertEqual(neural.choose([SINGLE, HALF], [HALF, SINGLE]), SINGLE)
        self.assertIsNone(neural.choose([HALF], []))
        for other in (
            SINGLE,
            dict(HALF, kind="scores"),
            dict(HALF, shape=[1, 2]),
            dict(HALF, space=HALF["space"].upper()),
        ):
            self.assertIsNone(neural.choose([HALF], [other]))
        chosen = neural.choose([HALF], [HALF])
        chosen["shape"][0] = 3
        self.assertEqual(HALF["shape"], [2])

    def test_validate_entire_list_before_choice(self):
        full = [dict(HALF, shape=[n]) for n in range(1, 17)]
        self.assertEqual(neural.profiles(full), full)
        for items in (None, HALF, [HALF, dict(HALF)], [HALF, {}], full + [SINGLE]):
            with self.subTest(items=items), self.assertRaises(neural.NegotiationError) as err:
                neural.choose([HALF], items)
            self.assertEqual(err.exception.code, "invalid_profile")

    def test_profile_bounds_and_grammar(self):
        limit = dict(HALF, space="x" * 200, shape=[1] * 6 + [256, 320])
        self.assertEqual(neural.profile(limit), limit)
        for overrides in (
            {"extra": True},
            {"space": ""},
            {"space": "x" * 201},
            {"space": "@1"},
            {"space": "x\n"},
            {"space": "café"},
            {"kind": "model"},
            {"kind": []},
            {"dtype": "float64"},
            {"dtype": {}},
            {"shape": [True]},
            {"shape": [2.0]},
            {"shape": []},
            {"shape": [0]},
            {"shape": [-1]},
            {"shape": [1] * 9},
            {"shape": [256, 321]},
            {"dtype": "float32", "shape": [40961]},
        ):
            with self.subTest(overrides=overrides), self.assertRaises(neural.NegotiationError):
                neural.profile(dict(HALF, **overrides))

    def test_little_endian_known_bytes(self):
        for spec, values, encoded in (
            (HALF, [1, -2], "ADwAwA"),
            (SINGLE, [0.25, -0.5], "AACAPgAAAL8"),
        ):
            part = neural.pack(spec, values)
            self.assertEqual(
                part, {"type": "application/vnd.motepost.tensor", "meta": spec, "bytes": encoded}
            )
            self.assertEqual(neural.unpack(part, [spec]), (spec, values))

    def test_flat_finite_values_that_fit(self):
        for bad in (
            None,
            [1],
            [1, 2, 3],
            [[1], [2]],
            [True, 1],
            [1, "2"],
            [float("inf"), 1],
            [1, float("nan")],
            [65536, 1],
            [10**500, 1],
        ):
            with self.subTest(values=bad), self.assertRaises(neural.NegotiationError):
                neural.pack(HALF, bad)
        with self.assertRaises(neural.NegotiationError):
            neural.pack(SINGLE, [1e40, 0])

    def test_profile_and_size_checked_before_decoding(self):
        part = neural.pack(HALF, [0, 1])
        with patch.object(neural, "unpack_part", side_effect=AssertionError):
            with self.assertRaises(neural.NegotiationError) as err:
                neural.unpack(part, [SINGLE])
            self.assertEqual(err.exception.code, "unsupported_profile")
            for bad in (dict(part, meta=dict(HALF, extra=1)), dict(part, bytes="A" * 300000)):
                with self.assertRaises(neural.NegotiationError):
                    neural.unpack(bad, [HALF])

    def test_reject_malformed_parts_and_noncanonical_bytes(self):
        part = neural.pack(HALF, [1, -2])
        # ADwAwB decodes to the same bytes as ADwAwA, with nonzero unused bits.
        for bad in (
            None,
            {},
            dict(part, text="x"),
            dict(part, type="application/octet-stream"),
            dict(part, bytes=None),
            dict(part, bytes="ADwAwB"),
            dict(part, bytes="ADwAwA=="),
            dict(part, bytes="ADwAw!"),
            dict(part, bytes="+DwAwA"),
        ):
            with self.subTest(part=bad), self.assertRaises(neural.NegotiationError) as err:
                neural.unpack(bad, [HALF])
            self.assertEqual(err.exception.code, "invalid_tensor")

    def test_nonfinite_wire_values(self):
        for spec, fmt in ((HALF, "<2e"), (SINGLE, "<2f")):
            for value in (float("nan"), float("inf"), -float("inf")):
                part = neural.pack_part(neural.TENSOR_TYPE, struct.pack(fmt, 0, value), spec)
                with self.assertRaises(neural.NegotiationError):
                    neural.unpack(part, [spec])


if __name__ == "__main__":
    unittest.main()
