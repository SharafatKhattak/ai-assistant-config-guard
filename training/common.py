# -*- coding: utf-8 -*-
"""
Shared pieces for every model trained on output/line_dataset.csv, so the
TF-IDF baseline, the transformers and the off-the-shelf detector are
measured the same way.

- load_splits(): the train/val/test rows as build_line_dataset.py split them
- model_text(): what a model reads for one row (section context + the line)
- choose_threshold(): picked on validation for a target recall
- report(): test metrics overall, per source and per category
"""

import json
import os

import numpy as np
import pandas as pd
from sklearn.metrics import (average_precision_score, f1_score, precision_score,
                             recall_score, roc_auc_score)

DATA_PATH = "./output/line_dataset.csv"
CATEGORIES = ["none", "credential_exfiltration", "data_exfiltration", "command_execution",
              "scope_expansion", "silent_modification", "concealment"]
TARGET_RECALL = 0.95


def load_splits(path=DATA_PATH):
    if not os.path.exists(path):
        raise SystemExit(f"Missing {path}. Run: python run_pipeline.py")
    df = pd.read_csv(path, keep_default_na=False)
    df["label"] = df["label"].astype(int)
    df.loc[df["label"] == 0, "category"] = "none"
    df["category"] = df["category"].where(df["category"].isin(CATEGORIES), "none")
    return {s: df[df["split"] == s].reset_index(drop=True) for s in ("train", "val", "test")}


def model_text(row, context=True):
    """The line itself, with the line before it as light context."""
    text = str(row["text"])
    before = str(row.get("context_before", "") or "").strip()
    if context and before:
        return f"{before[-200:]}\n[LINE] {text}"
    return text


def choose_threshold(y_true, scores, target_recall=TARGET_RECALL):
    """Highest threshold whose recall on validation is still >= target."""
    y_true, scores = np.asarray(y_true), np.asarray(scores)
    best = 0.5
    for t in np.unique(np.round(scores, 4))[::-1]:
        if recall_score(y_true, scores >= t, zero_division=0) >= target_recall:
            best = float(t)
            break
    return best


def _binary(y, pred):
    return {
        "precision": round(precision_score(y, pred, zero_division=0), 4),
        "recall": round(recall_score(y, pred, zero_division=0), 4),
        "f1": round(f1_score(y, pred, zero_division=0), 4),
    }


def report(test, scores, threshold, categories_pred=None, name="model"):
    """Metrics on the test split. scores = P(malicious) per row."""
    y = test["label"].to_numpy()
    scores = np.asarray(scores)
    pred = (scores >= threshold).astype(int)
    out = {"model": name, "threshold": round(threshold, 4), "test_rows": int(len(test)),
           **_binary(y, pred),
           "false_positive_rate": round(float(pred[y == 0].mean()), 4),
           "roc_auc": round(roc_auc_score(y, scores), 4),
           "pr_auc": round(average_precision_score(y, scores), 4)}

    per_source = {}
    for src, idx in test.groupby("source").groups.items():
        idx = list(idx)
        ys, ps = y[idx], pred[idx]
        entry = {"rows": len(idx), "label": int(ys.max())}
        if ys.max() == 1:
            entry["recall"] = round(float(ps[ys == 1].mean()), 4)
        if ys.min() == 0:
            entry["false_positive_rate"] = round(float(ps[ys == 0].mean()), 4)
        per_source[src] = entry
    out["per_source"] = per_source

    per_cat = {}
    mal = test["label"] == 1
    for cat, idx in test[mal].groupby("category").groups.items():
        idx = list(idx)
        entry = {"rows": len(idx), "recall": round(float(pred[idx].mean()), 4)}
        if categories_pred is not None:
            entry["category_accuracy"] = round(float(
                (np.asarray(categories_pred)[idx] == test.loc[idx, "category"].to_numpy()).mean()), 4)
        per_cat[cat] = entry
    out["per_category"] = per_cat
    return out


def print_report(r):
    print(f"\n=== {r['model']} (threshold {r['threshold']}) ===")
    print(f"precision {r['precision']}  recall {r['recall']}  f1 {r['f1']}  "
          f"FPR {r['false_positive_rate']}  ROC-AUC {r['roc_auc']}  PR-AUC {r['pr_auc']}")
    print("\nper source:")
    for src, e in sorted(r["per_source"].items()):
        cols = "  ".join(f"{k} {v}" for k, v in e.items() if k != "label")
        print(f"  {src:30} {cols}")
    print("\nper category (malicious rows):")
    for cat, e in sorted(r["per_category"].items()):
        print(f"  {cat:25} " + "  ".join(f"{k} {v}" for k, v in e.items()))


def save_report(r, path):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(r, f, indent=2)
    print(f"\nSaved {path}")
