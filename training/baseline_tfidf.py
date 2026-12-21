#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
TF-IDF + logistic regression baseline on the instruction-level dataset.

It trains in about a minute on a CPU and sets the bar the transformers must
beat: if a fine-tuned model is not clearly better than word and character
n-grams, the extra cost is not worth it.

Two models, as the scanner needs:
  1. malicious vs benign (threshold chosen on validation for 95% recall)
  2. attack category, trained on malicious rows only

Usage:
    python -m training.baseline_tfidf      (after python run_pipeline.py)
Writes results/baseline_tfidf.json
"""

import time

import numpy as np
from scipy.sparse import hstack
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression

from training.common import (choose_threshold, load_splits, model_text,
                             print_report, report, save_report)


def main():
    start = time.time()
    splits = load_splits()
    texts = {s: [model_text(r) for _, r in df.iterrows()] for s, df in splits.items()}
    print({s: len(df) for s, df in splits.items()})

    words = TfidfVectorizer(ngram_range=(1, 2), min_df=2, max_features=200_000, sublinear_tf=True)
    chars = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=3,
                            max_features=300_000, sublinear_tf=True)
    X = {"train": hstack([words.fit_transform(texts["train"]), chars.fit_transform(texts["train"])]).tocsr()}
    for s in ("val", "test"):
        X[s] = hstack([words.transform(texts[s]), chars.transform(texts[s])]).tocsr()

    clf = LogisticRegression(C=4.0, class_weight="balanced", max_iter=2000)
    clf.fit(X["train"], splits["train"]["label"])
    threshold = choose_threshold(splits["val"]["label"], clf.predict_proba(X["val"])[:, 1])

    mal = (splits["train"]["label"] == 1).to_numpy()
    cat_clf = LogisticRegression(C=4.0, class_weight="balanced", max_iter=2000)
    cat_clf.fit(X["train"][mal], splits["train"]["category"][mal])

    scores = clf.predict_proba(X["test"])[:, 1]
    cats = np.where(scores >= threshold, cat_clf.predict(X["test"]), "none")
    r = report(splits["test"], scores, threshold, cats, name="tfidf_logreg")
    r["train_seconds"] = round(time.time() - start, 1)
    print_report(r)
    save_report(r, "./results/baseline_tfidf.json")


if __name__ == "__main__":
    main()
