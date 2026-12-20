"""Synthetic tests, including a miniature untrained GPT-NeoX."""

from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest

from networks import finish, prefix, project, remove_prefix
from fit import read, save, solve
from tasks import KNOWN, NOVEL, calibration, cases
from weights import verify
from evaluate import Score

import torch
from transformers import GPTNeoXConfig, GPTNeoXForCausalLM


class TransferTests(unittest.TestCase):
    def test_resume_from_real_intermediate_state(self):
        torch.manual_seed(7)
        config = GPTNeoXConfig(num_hidden_layers=4, hidden_size=32, num_attention_heads=4,
                               intermediate_size=64, vocab_size=64, max_position_embeddings=64)
        model = GPTNeoXForCausalLM(config).eval()
        ids = torch.tensor([[1, 2, 3, 4, 5, 6]])
        expected = model(ids, use_cache=False, output_hidden_states=True)
        states = prefix(model, ids, 2)
        self.assertTrue(torch.equal(states, expected.hidden_states[2]))
        remove_prefix(model, 2)
        self.assertIsNone(model.gpt_neox.embed_in)
        self.assertEqual(len(model.gpt_neox.layers), 2)
        logits = model.embed_out(finish(model, states))
        torch.testing.assert_close(logits, expected.logits[:, -1])
        self.assertFalse(torch.allclose(logits, model.embed_out(finish(model, states.flip(1)))))

    def test_ridge_recovers_held_out_linear_relation(self):
        gen = torch.Generator().manual_seed(12)
        x = torch.randn(120, 5, generator=gen)
        y = x @ torch.randn(5, 9, generator=gen) + 2
        fit = solve(x[:100], y[:100])
        self.assertLess((project(x[100:], fit) - y[100:]).square().mean().item(), 0.005)
        self.assertGreater((project(x[100:].roll(1, 0), fit) - y[100:]).square().mean().item(), 1)

    def test_adapter_shape_and_digest(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "example.safetensors"
            data = {"weight": torch.zeros(512, 768), "mean_x": torch.ones(512), "mean_y": torch.ones(768)}
            save(data, p)
            self.assertTrue(torch.equal(read(p)["mean_x"], data["mean_x"]))
            with self.assertRaises(ValueError):
                verify(p, "0" * 64)
            for bad in (torch.ones(1), torch.full((512,), torch.nan)):
                save(dict(data, mean_x=bad), p)
                with self.assertRaises(ValueError):
                    read(p)

    def test_prompt_pairs_and_held_out_words(self):
        lexicon = {word for lines, _ in calibration() for s in lines for word in s.split()}
        self.assertTrue(set(KNOWN) <= lexicon)
        self.assertFalse(set(NOVEL) & lexicon)
        seen = set()
        for tag, prompts, answers in cases():
            self.assertEqual(len(set(answers)), 8)
            for prompt in prompts:
                self.assertNotIn(prompt, seen)
                seen.add(prompt)
            if tag.endswith("_first"):
                first = list(zip(prompts, answers, strict=True))
            if tag.endswith("_second"):
                for (a, x), b, y in zip(first, prompts, answers, strict=True):
                    self.assertEqual(a.rsplit("\n", 1)[0], b.rsplit("\n", 1)[0])
                    self.assertNotEqual(x, y)
        self.assertEqual(len(seen), 384)

    def test_optional_choice_is_a_local_ranking(self):
        from run import choose

        def encode(text, add_special_tokens):
            return SimpleNamespace(ids=[int(digit) for digit in text.strip()])
        tok = SimpleNamespace(encode=encode)
        logits = torch.tensor([[1., 2., 6., 4., 1., 3., 1., 5., 9.]])
        self.assertEqual(choose(tok, logits, list("76543210")), "2")
        for words in (list("76543211"), list("123"), ["12"] + list("3456789")):
            with self.assertRaises(ValueError):
                choose(tok, logits, words)

    def test_choice_and_free_scores_are_distinct(self):
        score = Score()
        logits = torch.tensor([[5., 3., 2.], [5., 1., 4.]])
        score.add(logits, logits, torch.tensor([1, 2]))
        self.assertEqual((score.free, score.among_eight, score.agrees_with_text), (0, 2, 2))
        self.assertEqual(score.report()["kl_nats"], 0)
