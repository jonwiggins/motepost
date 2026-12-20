"""Checks for the vector reference experiment. Standard library only, no model and no network.

  python3 experiments/vector_messages/test_vectors.py
"""
import hashlib
import json
import struct
import subprocess
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import references
import vecref
from encoders import Hashed, cosine
from wire import mp, read_rows, rows_part

REPO = HERE.parents[1]
GO = """package demo

func short() int { return 1 }

func (s *store) Put(key string, value []byte) error {
	if key == "" {
		return errEmpty
	}
	s.items[key] = value
	return nil
}

func total(values []int) int {
	sum := 0
	for _, v := range values {
		sum += v
	}
	return sum
}
"""
PY = """import os

def tiny():
    return 1

class Ledger:
    def spend(self, key, amount):
        if amount <= 0:
            raise ValueError("amount")
        self.rows[key] = self.rows.get(key, 0) - amount
        return self.rows[key]

def publish(path, data):
    staged = path + ".tmp"
    with open(staged, "wb") as f:
        f.write(data)
    os.link(staged, path)
    os.unlink(staged)
"""


def float16(rows):
    return [list(struct.unpack("<%de" % len(row), struct.pack("<%de" % len(row), *row))) for row in rows]


class Space(unittest.TestCase):
    def test_a_known_text_has_known_coordinates(self):
        # Every feature occurs once here, so the row needs SHA-256, a square root and a division:
        # the bytes are the same on every platform.
        row = vecref.vector("sealPacket(to, body)")
        self.assertEqual([i for i, x in enumerate(row) if x], [191, 196, 223, 267, 285, 322, 332, 416, 427, 447, 452])
        self.assertEqual([i for i, x in enumerate(row) if x < 0], [267, 322, 332, 416, 427])
        self.assertEqual(hashlib.sha256(struct.pack("<512e", *row)).hexdigest(),
                         "46641142339118396f4f1de1fd9c3f06a9f4f9cdb13ff8dcbb9387ef3fe17272")

    def test_repeated_features_are_damped(self):
        # Counts above one go through the natural logarithm, which may differ in the last bit by platform.
        row = vecref.vector("a a a b b HTTPServer2 x_y")
        for index, value in ((0, 0.212537), (22, -0.359856), (41, 0.212537), (54, -0.212537)):
            self.assertAlmostEqual(row[index], value, places=5)
        self.assertAlmostEqual(sum(x * x for x in row), 1.0, places=12)

    def test_names_split_into_subwords(self):
        self.assertAlmostEqual(cosine(vecref.vector("readTensorPart"), vecref.vector("read_tensor_part")), 1.0, places=12)
        self.assertLess(cosine(vecref.vector("readTensorPart"), vecref.vector("write_packet_body")), 0.2)

    def test_empty_text_is_a_zero_row(self):
        self.assertEqual(vecref.vector(" \n\t"), [0.0] * vecref.DIM)

    def test_functions_are_cut_from_go_and_python(self):
        self.assertEqual([name for name, _ in vecref.functions("demo.go", GO)], ["store.Put", "total"])
        self.assertEqual([name for name, _ in vecref.functions("demo.py", PY)], ["Ledger.spend", "publish"])
        body = dict(vecref.functions("demo.py", PY))["Ledger.spend"]
        self.assertTrue(body.startswith("    def spend(") and body.endswith("return self.rows[key]"))


class Wire(unittest.TestCase):
    def setUp(self):
        self.a, self.b = mp.Identity.generate(), mp.Identity.generate()
        self.rows = Hashed().embed(["func one() {}", "def two(): pass"])

    def carried(self, part):
        packet = self.a.seal(self.b.address, {"text": "rows", "parts": [part]})
        return self.b.open(self.a.address, packet)["body"]["parts"][0]

    def test_rows_travel_in_a_sealed_packet(self):
        part = self.carried(rows_part(self.rows, vecref.SPACE))
        self.assertEqual(part["meta"], {"dtype": "float16", "shape": [2, 512], "space": vecref.SPACE, "kind": "embedding"})
        self.assertEqual(read_rows(part, vecref.SPACE, 512), float16(self.rows))

    def test_a_tensor_in_another_space_or_layout_is_refused(self):
        part = self.carried(rows_part(self.rows, vecref.SPACE))
        for space, width in (("some/other-space", 512), (vecref.SPACE, 256), (vecref.SPACE + " ", None)):
            with self.subTest(space=space, width=width), self.assertRaises(ValueError):
                read_rows(part, space, width)
        unnamed = self.carried(rows_part(self.rows, None))
        with self.assertRaises(ValueError):
            read_rows(unnamed, vecref.SPACE)
        integers = mp.tensor_part("int8", [2, 2], bytes(4), vecref.SPACE)
        flat = mp.tensor_part("float16", [4], bytes(8), vecref.SPACE)
        text = mp.text_part("text/plain", "not an array")
        for other in (integers, flat, text, {"type": mp.TENSOR_TYPE}):
            with self.subTest(part=other.get("meta")), self.assertRaises(ValueError):
                read_rows(other, vecref.SPACE)

    def test_rows_of_unequal_width_are_not_packed(self):
        with self.assertRaises(ValueError):
            rows_part([[0.0, 1.0], [0.0]], vecref.SPACE)

    def test_the_standalone_reader_checks_the_layout(self):
        body = {"text": "rows", "parts": [vecref.pack(self.rows)]}
        self.assertEqual([list(row) for row in vecref.unpack(body)], float16(self.rows))
        self.assertEqual(self.carried(body["parts"][0]), body["parts"][0])
        for change in ({"dtype": "float32"}, {"shape": [2, 256]}, {"shape": [3, 512]}, {"shape": [0, 512]}):
            part = dict(body["parts"][0], meta=dict(body["parts"][0]["meta"], **change))
            with self.subTest(change=change), self.assertRaises(ValueError):
                vecref.unpack({"parts": [part]})
        other = dict(body["parts"][0], meta=dict(body["parts"][0]["meta"], space="some/other-space"))
        with self.assertRaises(StopIteration):
            vecref.unpack({"parts": [other]})


class Resolve(unittest.TestCase):
    def setUp(self):
        self.held = [("demo.go", name, body) for name, body in vecref.functions("demo.go", GO)]
        self.held += [("demo.py", name, body) for name, body in vecref.functions("demo.py", PY)]

    def test_an_exact_copy_scores_one(self):
        rows = [vecref.vector(body) for _, _, body in self.held]
        found = vecref.resolve(rows, self.held)
        self.assertEqual([f["best"] for f in found], ["demo.go:store.Put", "demo.go:total", "demo.py:Ledger.spend", "demo.py:publish"])
        self.assertTrue(all(f["score"] == 1.0 and f["runner_up"] < 0.5 for f in found), found)

    def test_an_edited_and_a_renamed_function_still_resolve(self):
        edited = dict(vecref.functions("demo.go", GO))["total"].replace("sum += v", "sum += 2 * v")
        renamed = dict(vecref.functions("demo.py", PY))["publish"].replace("def publish(", "def _publish_once(")
        found = vecref.resolve([vecref.vector(edited), vecref.vector(renamed)], self.held)
        self.assertEqual([f["best"] for f in found], ["demo.go:total", "demo.py:publish"])
        self.assertTrue(all(0.8 < f["score"] < 1.0 for f in found), found)

    def test_a_function_the_receiver_lacks_still_gets_a_nearest_match(self):
        # There is no "absent" answer. The score is all a receiver has to judge by.
        stranger = "func (c *cache) evict(now time.Time) {\n\tfor k, e := range c.items {\n\t\tif e.expired(now) {\n\t\t\tdelete(c.items, k)\n\t\t}\n\t}\n}"
        found = vecref.resolve([vecref.vector(stranger)], self.held)[0]
        self.assertLess(found["score"], 0.5)

    def test_refer_names_what_is_missing(self):
        with self.assertRaises(KeyError):
            vecref.refer(["demo.go:total", "demo.go:missing"], self.held)

    def test_the_commands_round_trip_in_this_checkout(self):
        wanted = ["experiments/vector_messages/vecref.py:vector", "experiments/vector_messages/vecref.py:functions"]
        script = str(HERE / "vecref.py")
        body = subprocess.run([sys.executable, "-B", script, "refer", *wanted], cwd=REPO, capture_output=True, check=True).stdout
        a, b = mp.Identity.generate(), mp.Identity.generate()
        opened = b.open(a.address, a.seal(b.address, json.loads(body)))
        answer = subprocess.run([sys.executable, "-B", script, "resolve"], cwd=REPO, input=json.dumps(opened).encode(), capture_output=True, check=True)
        result = json.loads(answer.stdout)
        self.assertEqual(result["space"], vecref.SPACE)
        self.assertEqual([(row["best"], row["score"]) for row in result["rows"]], [(name, 1.0) for name in wanted])


class Exchange(unittest.TestCase):
    def setUp(self):
        self.candidates = [{"file": "demo.go", "name": name, "body": body} for name, body in vecref.functions("demo.go", GO)]
        self.candidates += [{"file": "demo.py", "name": name, "body": body} for name, body in vecref.functions("demo.py", PY)]

    def test_the_receiver_answers_each_row_in_a_sealed_reply(self):
        sender = receiver = None
        sender, receiver = references.Peer(Hashed()), references.Peer(Hashed())
        matches, size = references.ask(sender, receiver, [c["body"] for c in self.candidates], self.candidates)
        self.assertEqual([m[0]["name"] for m in matches], [c["name"] for c in self.candidates])
        self.assertEqual(references.tally(matches, [{c["name"]} for c in self.candidates]), {"n": 4, "top1": 4, "top3": 4})
        self.assertGreater(size, 5 * 512 * 2)

    def test_a_different_space_under_the_same_name_is_noticed(self):
        class Shifted(Hashed):
            def embed(self, texts):
                return [row[1:] + row[:1] for row in super().embed(texts)]
        with self.assertRaises(ValueError):
            references.ask(references.Peer(Shifted()), references.Peer(Hashed()), ["func total() {}"], self.candidates)

    def test_a_receiver_without_the_space_refuses(self):
        class Other(Hashed):
            space = "some/other-space"
        with self.assertRaises(ValueError):
            references.ask(references.Peer(Other()), references.Peer(Hashed()), ["func total() {}"], self.candidates)


if __name__ == "__main__":
    unittest.main()
