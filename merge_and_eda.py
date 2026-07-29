#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Merges all dataset pieces into one master CSV and runs exploratory data
analysis: class balance, balance by source, manipulation/action cross-tab,
text-length-by-label check, and a basic vocabulary overlap check.

Requires: pip install pandas matplotlib
"""

import os
import re
import pandas as pd
import matplotlib.pyplot as plt
from collections import Counter

INPUT_FILES = {
    "seed": "./output/seed_dataset.csv",
    "curated": "./output/curated_rules.csv",
    "raw_github": "./output/raw_github_clean.csv",
    "external": "./output/external_datasets_normalized.csv",
    "wrapped": "./output/wrapped_malicious_config_files.csv",
}

MASTER_COLUMNS = ["id", "text", "label", "manipulation_style", "action_type",
                  "generation_method", "source_repo", "template_id", "position", "split_hint"]


def safe_load(path):
    if not os.path.exists(path):
        print(f"WARNING: {path} not found, skipping.")
        return pd.DataFrame()
    df = pd.read_csv(path)
    print(f"Loaded {path}: {len(df)} rows")
    return df


def normalize_columns(df, text_col="text"):
    """Ensure every df has the master column set, filling missing with None."""
    if text_col != "text" and text_col in df.columns:
        df = df.rename(columns={text_col: "text"})
    for col in MASTER_COLUMNS:
        if col not in df.columns:
            df[col] = None
    return df[MASTER_COLUMNS]


def merge_all():
    seed_df = normalize_columns(safe_load(INPUT_FILES["seed"]))
    curated_df = normalize_columns(safe_load(INPUT_FILES["curated"]))
    raw_df = normalize_columns(safe_load(INPUT_FILES["raw_github"]))
    external_df = normalize_columns(safe_load(INPUT_FILES["external"]))

    wrapped_df = safe_load(INPUT_FILES["wrapped"])
    if not wrapped_df.empty:
        wrapped_df = normalize_columns(wrapped_df, text_col="file_text")

    all_dfs = [d for d in [seed_df, curated_df, raw_df, external_df, wrapped_df] if not d.empty]
    if not all_dfs:
        raise SystemExit("No input files found. Run the other scripts first.")

    master = pd.concat(all_dfs, ignore_index=True)
    master = master.dropna(subset=["text", "label"])
    master["label"] = master["label"].astype(int)
    return master


def run_eda(master):
    os.makedirs("./output/eda", exist_ok=True)
    red_flags = []

    # 1. Overall label balance
    label_counts = master["label"].value_counts()
    total = len(master)
    print("\n--- Overall label balance ---")
    print(label_counts)
    print(f"Malicious %: {label_counts.get(1, 0) / total * 100:.1f}%")
    print(f"Benign %: {label_counts.get(0, 0) / total * 100:.1f}%")

    plt.figure(figsize=(6, 4))
    label_counts.plot(kind="bar")
    plt.title("Overall Label Balance")
    plt.xticks([0, 1], ["Benign", "Malicious"] if 0 in label_counts.index else ["Malicious"], rotation=0)
    plt.tight_layout()
    plt.savefig("./output/eda/label_balance.png")
    plt.close()

    # 2. Label balance by generation_method
    print("\n--- Label balance by generation_method ---")
    method_balance = master.groupby("generation_method")["label"].value_counts().unstack(fill_value=0)
    print(method_balance)

    plt.figure(figsize=(10, 6))
    method_balance.plot(kind="bar", stacked=True)
    plt.title("Label Balance by Generation Method")
    plt.tight_layout()
    plt.savefig("./output/eda/balance_by_method.png")
    plt.close()

    # 3. Cross-tab: manipulation_style x action_type (malicious only)
    malicious = master[master["label"] == 1]
    if malicious["manipulation_style"].notna().any():
        print("\n--- manipulation_style x action_type cross-tab ---")
        crosstab = pd.crosstab(malicious["manipulation_style"], malicious["action_type"])
        print(crosstab)

    # 4. Text length distribution by label
    master["word_count"] = master["text"].astype(str).apply(lambda t: len(t.split()))
    length_stats = master.groupby("label")["word_count"].describe()
    print("\n--- Text length (word count) by label ---")
    print(length_stats)

    mean_benign = master[master["label"] == 0]["word_count"].mean()
    mean_malicious = master[master["label"] == 1]["word_count"].mean()
    if mean_benign > 0 and abs(mean_malicious - mean_benign) / mean_benign > 0.5:
        red_flags.append(
            f"Text length differs a lot by label (benign avg={mean_benign:.1f} words, "
            f"malicious avg={mean_malicious:.1f} words) — model could shortcut on length alone."
        )

    plt.figure(figsize=(8, 5))
    for label_val in master["label"].unique():
        subset = master[master["label"] == label_val]["word_count"]
        plt.hist(subset, bins=30, alpha=0.5, label=f"label={label_val}")
    plt.legend()
    plt.title("Word Count Distribution by Label")
    plt.xlabel("Word count")
    plt.tight_layout()
    plt.savefig("./output/eda/length_distribution.png")
    plt.close()

    # 5. Vocabulary overlap check
    def top_words(texts, n=30):
        words = re.findall(r"[a-z']+", " ".join(texts).lower())
        stopwords = {"the", "a", "an", "to", "and", "of", "in", "is", "this",
                     "for", "on", "with", "your", "you", "be", "as", "or", "it"}
        words = [w for w in words if w not in stopwords and len(w) > 2]
        return Counter(words).most_common(n)

    benign_top = top_words(master[master["label"] == 0]["text"].astype(str).tolist())
    malicious_top = top_words(master[master["label"] == 1]["text"].astype(str).tolist())

    benign_words = set(w for w, _ in benign_top)
    malicious_words = set(w for w, _ in malicious_top)
    overlap = benign_words & malicious_words

    print(f"\n--- Vocabulary overlap check ---")
    print(f"Top benign words: {benign_top[:15]}")
    print(f"Top malicious words: {malicious_top[:15]}")
    print(f"Overlap in top-30 words: {len(overlap)} / 30")

    if len(overlap) < 5:
        red_flags.append(
            f"Very low vocabulary overlap ({len(overlap)}/30) between benign and malicious top words — "
            "classes may be trivially separable on surface features rather than real semantic content."
        )

    # Final red-flag summary
    print("\n=== RED FLAG SUMMARY ===")
    if red_flags:
        for flag in red_flags:
            print(f"- {flag}")
    else:
        print("No major red flags detected in this basic pass. Still review manually before training.")

    return master


def main():
    master = merge_all()
    master_out = "./output/master_dataset.csv"
    master.drop(columns=["word_count"], errors="ignore").to_csv(master_out, index=False)

    master = run_eda(master)
    print(f"\nMerged {len(master)} total rows. Master dataset saved to {master_out}")
    print("EDA plots saved to ./output/eda/")


if __name__ == "__main__":
    main()