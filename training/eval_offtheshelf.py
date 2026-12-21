#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Runs an existing, publicly released prompt-injection detector on the same
test split, with no retraining, so the project can show what a general
detector misses in AI-assistant instruction files.

Two thresholds are reported:
  - the detector's own default (0.5), as anyone using it off the shelf would
  - a threshold chosen on validation for 95% recall, the same rule our own
    models get, so the comparison is fair

Usage (needs internet access to Hugging Face, e.g. on Kaggle):
    python -m training.eval_offtheshelf
    python -m training.eval_offtheshelf --model meta-llama/Prompt-Guard-86M --positive-label MALICIOUS
Writes results/offtheshelf_<name>.json
"""

import argparse

import numpy as np

from training.common import choose_threshold, load_splits, print_report, report, save_report

DEFAULT_MODEL = "protectai/deberta-v3-base-prompt-injection-v2"


def injection_scores(classify, texts, positive_label, batch_size=32):
    """P(injection) per text. `classify` is a transformers text-classification
    pipeline (or anything with the same call signature and output)."""
    scores = []
    for i in range(0, len(texts), batch_size):
        outputs = classify(texts[i:i + batch_size], top_k=None, truncation=True, max_length=512)
        for labels in outputs:
            by_label = {d["label"].upper(): d["score"] for d in labels}
            scores.append(by_label.get(positive_label.upper(), 0.0))
    return np.array(scores, dtype=np.float32)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    p.add_argument("--model", default=DEFAULT_MODEL)
    p.add_argument("--positive-label", default="INJECTION",
                   help="the label the detector uses for an attack")
    p.add_argument("--data", default="./output/line_dataset.csv")
    p.add_argument("--batch-size", type=int, default=32)
    args = p.parse_args(argv)

    import torch
    from transformers import pipeline

    classify = pipeline("text-classification", model=args.model,
                        device=0 if torch.cuda.is_available() else -1)
    splits = load_splits(args.data)
    # the detector reads the line alone, as it would in a chat input
    val = injection_scores(classify, splits["val"]["text"].astype(str).tolist(),
                           args.positive_label, args.batch_size)
    test = injection_scores(classify, splits["test"]["text"].astype(str).tolist(),
                            args.positive_label, args.batch_size)

    short = args.model.split("/")[-1]
    for label, threshold in (("default", 0.5),
                             ("val95", choose_threshold(splits["val"]["label"], val))):
        r = report(splits["test"], test, threshold, name=f"{short} ({label} threshold)")
        r["model_id"] = args.model
        print_report(r)
        save_report(r, f"./results/offtheshelf_{short}_{label}.json")


if __name__ == "__main__":
    main()
