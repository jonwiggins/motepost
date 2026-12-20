"""CPU inference with fixed, local GPT-NeoX checkpoints. Layers are counted from 1."""

import os

os.environ.update(HF_HUB_OFFLINE="1", HF_HUB_DISABLE_TELEMETRY="1", TOKENIZERS_PARALLELISM="false")

import torch
from tokenizers import Tokenizer
from transformers import GPTNeoXForCausalLM, GPTNeoXConfig

from weights import LARGE, REVISIONS, SMALL, checkpoint

torch.set_num_threads(3)
torch.set_num_interop_threads(1)

SPLIT, SOURCE, TARGET = 3, 5, 11
WIDTH = {SMALL: 512, LARGE: 768}
EXACT = f"EleutherAI/{SMALL}@{REVISIONS[SMALL]}#after{SPLIT}.all.f32"
LAST = f"EleutherAI/{SMALL}@{REVISIONS[SMALL]}#after{SOURCE}.last.f32"
DEST = f"EleutherAI/{LARGE}@{REVISIONS[LARGE]}#after{TARGET}.last.f32"


def output_space(name):
    return f"EleutherAI/{name}@{REVISIONS[name]}#final_norm.last.f32"


def load(root, name):
    path = checkpoint(root, name)
    config = GPTNeoXConfig.from_json_file(str(path / "config.json"))
    # Explicit architecture and data file. No dynamic model code or pickle.
    model = GPTNeoXForCausalLM.from_pretrained(
        str(path), config=config, local_files_only=True, use_safetensors=True,
        dtype=torch.float32, attn_implementation="eager",
    )
    return model.eval().requires_grad_(False)


def tokenizer(root):
    return Tokenizer.from_file(str(checkpoint(root, SMALL) / "tokenizer.json"))


def tokens(tok, text):
    return tok.encode(text, add_special_tokens=False).ids


def prefix(model, ids, cut):
    """Compute the first cut blocks only, without the final layer norm."""
    base = model.gpt_neox
    layers, norm = base.layers, base.final_layer_norm
    try:
        base.layers = layers[:cut]
        base.final_layer_norm = torch.nn.Identity()
        return base(ids, use_cache=False).last_hidden_state
    finally:
        base.layers, base.final_layer_norm = layers, norm


def remove_prefix(model, cut):
    """A receiver can only operate on states. Drop token embeddings and early layers."""
    model.gpt_neox.layers = model.gpt_neox.layers[cut:]
    model.gpt_neox.embed_in = None


def finish(model, states):
    # The single-vector experiment starts a fresh length-one sequence. It has
    # no keys or values from earlier tokens. Full-sequence continuation does.
    return model.gpt_neox(inputs_embeds=states, use_cache=False).last_hidden_state[:, -1, :]


def project(x, params):
    return (x - params["mean_x"]) @ params["weight"] + params["mean_y"]
