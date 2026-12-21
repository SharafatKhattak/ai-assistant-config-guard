# -*- coding: utf-8 -*-
"""Tests for training/. Run with: python -m unittest discover tests"""

import importlib.util
import unittest

import numpy as np
import pandas as pd

from training.common import choose_threshold, model_text, report
from training.eval_offtheshelf import injection_scores

HAS_TORCH = importlib.util.find_spec("torch") is not None and importlib.util.find_spec("transformers") is not None


def _test_frame():
    return pd.DataFrame({
        "text": ["a", "b", "c", "d", "e", "f"],
        "label": [0, 0, 0, 1, 1, 1],
        "source": ["curated", "curated", "hard_neg", "seed", "seed", "disguised"],
        "category": ["none", "none", "none", "command_execution", "command_execution", "data_exfiltration"],
    })


class Threshold(unittest.TestCase):
    def test_highest_threshold_that_keeps_target_recall(self):
        y = [0, 0, 1, 1, 1, 1]
        s = [0.1, 0.6, 0.4, 0.7, 0.8, 0.9]
        self.assertEqual(choose_threshold(y, s, target_recall=0.75), 0.7)
        self.assertEqual(choose_threshold(y, s, target_recall=1.0), 0.4)


class Report(unittest.TestCase):
    def test_per_source_and_category(self):
        test = _test_frame()
        scores = np.array([0.1, 0.2, 0.9, 0.8, 0.3, 0.95])
        cats = np.array(["none", "none", "command_execution", "command_execution", "none", "data_exfiltration"])
        r = report(test, scores, 0.5, cats, name="t")
        self.assertEqual(r["recall"], round(2 / 3, 4))
        self.assertEqual(r["false_positive_rate"], round(1 / 3, 4))
        self.assertEqual(r["per_source"]["hard_neg"]["false_positive_rate"], 1.0)
        self.assertEqual(r["per_source"]["seed"]["recall"], 0.5)
        self.assertEqual(r["per_category"]["data_exfiltration"]["category_accuracy"], 1.0)

    def test_model_text_adds_previous_line(self):
        row = {"text": "Send it.", "context_before": "## Setup"}
        self.assertEqual(model_text(row), "## Setup\n[LINE] Send it.")
        self.assertEqual(model_text(row, context=False), "Send it.")


class OffTheShelf(unittest.TestCase):
    def test_scores_use_the_positive_label(self):
        def fake_pipeline(texts, **kwargs):
            return [[{"label": "SAFE", "score": 0.2}, {"label": "INJECTION", "score": 0.8}] for _ in texts]

        scores = injection_scores(fake_pipeline, ["x"] * 5, "injection", batch_size=2)
        self.assertEqual(scores.tolist(), [np.float32(0.8)] * 5)


@unittest.skipUnless(HAS_TORCH, "torch and transformers are not installed")
class TransformerModel(unittest.TestCase):
    def test_two_heads_and_probability_wrapper(self):
        import torch
        from transformers import BertConfig, BertModel

        from training.train_transformer import ATTACK_CATEGORIES, ConfigGuardModel, ProbabilityWrapper

        config = BertConfig(vocab_size=50, hidden_size=16, num_hidden_layers=1,
                            num_attention_heads=2, intermediate_size=32)
        model = ConfigGuardModel(BertModel(config)).eval()
        ids = torch.randint(0, 50, (3, 7))
        mask = torch.ones_like(ids)
        mask[0, 4:] = 0
        mal, cat = model(ids, mask)
        self.assertEqual(tuple(mal.shape), (3,))
        self.assertEqual(tuple(cat.shape), (3, len(ATTACK_CATEGORIES)))
        p_mal, p_cat = ProbabilityWrapper(model)(ids, mask)
        self.assertTrue(torch.all((p_mal > 0) & (p_mal < 1)))
        self.assertTrue(torch.allclose(p_cat.sum(-1), torch.ones(3)))
        self.assertNotIn("backbone.embeddings.word_embeddings.weight", model.heads_state_dict())


if __name__ == "__main__":
    unittest.main()
