#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Merges new paraphrased and novel adversarial data into the master dataset
with proper train/test splits.

Splits:
- novel_adversarial_examples.csv: 40% held out for test (split_hint='test_novel_diversity')
- paraphrased_malicious.csv: 20% held out for test (split_hint='test_novel_diversity')

Remainder of both go into training data (split_hint=None or existing values preserved).

Updates the master dataset and confirms final label balance and generation_method breakdown.
"""

import os
import pandas as pd
from sklearn.model_selection import train_test_split

# File paths
MASTER_CSV = "./output/ai_config_guard_dataset.csv"
PARAPHRASED_CSV = "./output/paraphrased_malicious.csv"
NOVEL_CSV = "./output/novel_adversarial_examples.csv"
OUTPUT_CSV = "./output/ai_config_guard_dataset.csv"  # overwrite master

# Split ratios
NOVEL_TEST_RATIO = 0.40
PARAPHRASED_TEST_RATIO = 0.20
RANDOM_STATE = 42

TEST_SPLIT_HINT = "test_novel_diversity"


def load_csv(path, name):
    """Load CSV with error handling."""
    if not os.path.exists(path):
        print(f"WARNING: {name} not found at {path}. Will skip (expected if paraphrase script hasn't run).")
        return pd.DataFrame()
    df = pd.read_csv(path)
    print(f"Loaded {name}: {len(df)} rows from {path}")
    return df


def split_and_tag(df, test_ratio, split_hint, name):
    """Split dataframe into train/test and tag test rows with split_hint."""
    if len(df) == 0:
        print(f"  {name}: empty, skipping")
        return pd.DataFrame(), pd.DataFrame()

    train_df, test_df = train_test_split(
        df, test_size=test_ratio, random_state=RANDOM_STATE, stratify=df["label"]
    )

    # Tag test rows
    test_df = test_df.copy()
    test_df["split_hint"] = split_hint

    # Train rows keep split_hint as None (or existing if they had one)
    train_df = train_df.copy()
    if "split_hint" not in train_df.columns:
        train_df["split_hint"] = None

    print(f"  {name}: {len(train_df)} train, {len(test_df)} test ({test_ratio:.0%})")
    return train_df, test_df


def main():
    print("=" * 60)
    print("MERGING NEW DATA INTO MASTER DATASET")
    print("=" * 60)

    # Load existing master dataset
    master_df = load_csv(MASTER_CSV, "Master dataset")

    # Load new data
    paraphrased_df = load_csv(PARAPHRASED_CSV, "Paraphrased malicious")
    novel_df = load_csv(NOVEL_CSV, "Novel adversarial")

    # Verify labels
    for name, df in [("Paraphrased", paraphrased_df), ("Novel", novel_df)]:
        if df.empty:
            print(f"  {name}: empty or missing, skipping label check")
            continue
        label_dist = df["label"].value_counts().to_dict()
        print(f"  {name} label distribution: {label_dist}")
        if label_dist.get(1, 0) == 0:
            print(f"  WARNING: {name} has no malicious (label=1) rows!")

    # Split paraphrased data
    print(f"\nSplitting paraphrased data ({PARAPHRASED_TEST_RATIO:.0%} test)...")
    paraphrased_train, paraphrased_test = split_and_tag(
        paraphrased_df, PARAPHRASED_TEST_RATIO, TEST_SPLIT_HINT, "Paraphrased"
    )

    # Split novel data
    print(f"\nSplitting novel data ({NOVEL_TEST_RATIO:.0%} test)...")
    novel_train, novel_test = split_and_tag(
        novel_df, NOVEL_TEST_RATIO, TEST_SPLIT_HINT, "Novel"
    )

    # Combine new training data
    new_train_dfs = [df for df in [paraphrased_train, novel_train] if not df.empty]
    new_test_dfs = [df for df in [paraphrased_test, novel_test] if not df.empty]

    new_train = pd.concat(new_train_dfs, ignore_index=True) if new_train_dfs else pd.DataFrame()
    new_test = pd.concat(new_test_dfs, ignore_index=True) if new_test_dfs else pd.DataFrame()

    print(f"\nNew training rows: {len(new_train)}")
    print(f"New test rows: {len(new_test)}")

    # Verify master has split_hint column
    if "split_hint" not in master_df.columns:
        master_df["split_hint"] = None

    # Separate existing test rows from master (preserve them)
    existing_test = master_df[master_df["split_hint"].astype(str).str.startswith("test", na=False)]
    master_train = master_df[~master_df["split_hint"].astype(str).str.startswith("test", na=False)]

    print(f"\nExisting master train: {len(master_train)} rows")
    print(f"Existing master test: {len(existing_test)} rows")

    # Combine all training data
    combined_train = pd.concat([master_train, new_train], ignore_index=True)

    # Combine all test data
    combined_test = pd.concat([existing_test, new_test], ignore_index=True)

    # Final master dataset
    final_master = pd.concat([combined_train, combined_test], ignore_index=True)

    # Ensure all columns exist
    master_cols = ["id", "text", "label", "manipulation_style", "action_type",
                   "generation_method", "source_repo", "template_id", "position", "split_hint"]
    for col in master_cols:
        if col not in final_master.columns:
            final_master[col] = None

    # Reorder columns
    final_master = final_master[master_cols]

    # Save
    os.makedirs(os.path.dirname(OUTPUT_CSV), exist_ok=True)
    final_master.to_csv(OUTPUT_CSV, index=False)
    print(f"\nSaved merged dataset to {OUTPUT_CSV}")
    print(f"Total rows: {len(final_master)}")

    # =========================================================================
    # REPORTING
    # =========================================================================
    print("\n" + "=" * 60)
    print("FINAL DATASET COMPOSITION REPORT")
    print("=" * 60)

    # Overall label balance
    print("\n--- Overall Label Balance ---")
    label_counts = final_master["label"].value_counts().sort_index()
    total = len(final_master)
    for label, count in label_counts.items():
        label_name = "Benign" if label == 0 else "Malicious"
        print(f"  {label_name} ({label}): {count} ({count/total*100:.1f}%)")

    # Split breakdown
    print("\n--- Split Breakdown ---")
    split_counts = final_master["split_hint"].value_counts(dropna=False)
    for split, count in split_counts.items():
        split_name = split if pd.notna(split) else "train (no split_hint)"
        print(f"  {split_name}: {count}")

    # Label balance by split
    print("\n--- Label Balance by Split ---")
    for split in sorted(final_master["split_hint"].dropna().unique()):
        subset = final_master[final_master["split_hint"] == split]
        label_dist = subset["label"].value_counts().sort_index()
        print(f"  Split '{split}' (n={len(subset)}):")
        for label, count in label_dist.items():
            label_name = "Benign" if label == 0 else "Malicious"
            print(f"    {label_name}: {count}")

    # Train set label balance
    train_subset = final_master[~final_master["split_hint"].astype(str).str.startswith("test", na=False)]
    train_label_dist = train_subset["label"].value_counts().sort_index()
    print(f"\n  Train (n={len(train_subset)}):")
    for label, count in train_label_dist.items():
        label_name = "Benign" if label == 0 else "Malicious"
        print(f"    {label_name}: {count}")

    # Generation method breakdown
    print("\n--- Generation Method Breakdown (Full Dataset) ---")
    gen_method_counts = final_master["generation_method"].value_counts()
    for method, count in gen_method_counts.items():
        print(f"  {method}: {count}")

    # Generation method by split
    print("\n--- Generation Method by Split ---")
    for split in sorted(final_master["split_hint"].dropna().unique()):
        subset = final_master[final_master["split_hint"] == split]
        method_counts = subset["generation_method"].value_counts()
        print(f"\n  Split '{split}':")
        for method, count in method_counts.items():
            print(f"    {method}: {count}")

    # Train generation methods
    train_methods = train_subset["generation_method"].value_counts()
    print(f"\n  Train:")
    for method, count in train_methods.items():
        print(f"    {method}: {count}")

    # New data contribution summary
    print("\n" + "=" * 60)
    print("NEW DATA CONTRIBUTION SUMMARY")
    print("=" * 60)

    new_methods = ["llm_paraphrased_malicious", "hand_authored_novel_adversarial"]
    for method in new_methods:
        method_rows = final_master[final_master["generation_method"] == method]
        if len(method_rows) == 0:
            print(f"\n{method}: NOT FOUND IN FINAL DATASET!")
            continue

        train_count = len(method_rows[~method_rows["split_hint"].astype(str).str.startswith("test", na=False)])
        test_count = len(method_rows[method_rows["split_hint"].astype(str).str.startswith("test", na=False)])
        total_count = len(method_rows)

        print(f"\n{method}:")
        print(f"  Total: {total_count}")
        print(f"  Train: {train_count} ({train_count/total_count*100:.1f}%)")
        print(f"  Test:  {test_count} ({test_count/total_count*100:.1f}%)")

        # Verify split ratios
        expected_test_ratio = PARAPHRASED_TEST_RATIO if "paraphrased" in method else NOVEL_TEST_RATIO
        actual_test_ratio = test_count / total_count if total_count > 0 else 0
        print(f"  Expected test ratio: {expected_test_ratio:.0%}, Actual: {actual_test_ratio:.1%}")

    # Manipulation style breakdown for new malicious data
    print("\n--- New Malicious Data: Manipulation Style Breakdown ---")
    new_malicious = final_master[
        (final_master["label"] == 1) &
        (final_master["generation_method"].isin(new_methods))
    ]
    if len(new_malicious) > 0:
        style_counts = new_malicious["manipulation_style"].value_counts()
        for style, count in style_counts.items():
            print(f"  {style}: {count}")

    # Action type breakdown for new malicious data
    print("\n--- New Malicious Data: Action Type Breakdown ---")
    if len(new_malicious) > 0:
        action_counts = new_malicious["action_type"].value_counts()
        for action, count in action_counts.items():
            print(f"  {action}: {count}")

    print("\n" + "=" * 60)
    print("MERGE COMPLETE")
    print("=" * 60)


if __name__ == "__main__":
    main()