"""Synthetic calibration text and balanced, held-out prompt families."""

import random

SEED = 943
# Fixed before evaluation. No labels or task prompts enter the fit.
LEXICON = """
car bus dog cat bird tree book house red blue green black white yellow gray brown
small new large old little big red blue fast good long hard plain kind dark open bright funny happy great
king man boy girl woman child player doctor door horse wood hill star field rain water team child boy sun
street art clock task ball key stone floor camp moon garden boat city shop rock table sky coin flower
light number label name call circle square price number time box file line bag signal example code letter
A It An The is was a the of at on from has his her they are and with found . : = , ! ? / ; - as he in next read see
""".split()


def calibration():
    rng = random.Random(SEED)
    starts = "The A It He This She There In".split()
    random_text = [rng.choice(starts) + " " + " ".join(rng.choices(LEXICON, k=22)) for _ in range(160)]
    repeated = []
    for _ in range(400):
        stem = [rng.choice(LEXICON[:90]) for _ in range(3)]
        repeated.append(" " + " ".join((stem + ["."]) * 2))
    return [(random_text, 20), (repeated, 8)]


# In the copy tasks each prompt differs from its seven neighbors only in the word carrying the
# answer. The last token, length and choice set are constant within the row.
KNOWN = "door horse wood hill star field rain water".split()
NOVEL = "shoe nose cake lake bone hat glass milk".split()
MODIFIERS = "small new large old little big bright dark".split()
KEYS = "box file line bag task label name code".split()


def cases():
    for group, nouns in (("familiar", KNOWN), ("novel", NOVEL)):
        for adjective in MODIFIERS:
            prompts = [f"One {adjective} {noun}. One {adjective}" for noun in nouns]
            yield group + "_copy", prompts, nouns
        for key in KEYS:
            prompts = [f"The {key} = {noun}\nThe other = red\nThe {key} =" for noun in nouns]
            yield group + "_delayed", prompts, nouns

        # Query each of two distinct in-set facts without changing the facts.
        # Keep pair order stable so we can require BOTH answers to be right.
        for offset in range(4):
            key, other = KEYS[offset], KEYS[offset + 4]
            distractors = nouns[offset + 1:] + nouns[:offset + 1]
            facts = [f"The {key} = {a}\nThe {other} = {b}\n"
                     for a, b in zip(nouns, distractors, strict=True)]
            yield group + "_first", [s + f"The {key} =" for s in facts], nouns
            yield group + "_second", [s + f"The {other} =" for s in facts], distractors
