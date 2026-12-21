#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Builds the LINE-LEVEL dataset: one row per instruction, which is what the
classifier is trained on and what the scanner scores at run time.

For every source file the same steps run as in production:
    reveal(file)  ->  segment(model_text)  ->  one row per segment
so the model trains on decoded payloads and cleaned text, exactly as it
will see them later.

Labels per source:
  seed_dataset.csv               malicious rows: label 1 (single instruction)
                                 synthetic benign bundles: every line label 0
  wrapped_malicious_config_files the injected line is label 1, the template
                                 lines label 0
  disguised_dataset.csv          as given (single instruction)
  novel_adversarial_examples.csv label 1 (single instruction)
  curated_rules.csv,
  raw_github_clean.csv           every line of a real benign file: label 0
  real_world_confirmed.csv       only the reviewed benign files are used;
                                 the malicious file has no line labels yet
  external_datasets_subsampled   as given (chatbot prompts, not config text)

Rows with no file of their own get context lines borrowed from a random
benign file, so every row looks like a line inside a real file.

Identical texts are kept once; a text seen with both labels is dropped and
counted. The split is by group: every attack phrase, template group or
source file goes wholly to train, val or test, so near-copies of a test
row are never trained on.

Output: ./output/line_dataset.csv
"""

import hashlib
import os
import random
import re
from collections import Counter, defaultdict

import pandas as pd

from scanner.reveal import reveal
from scanner.segment import segment, with_context

OUT = "./output/line_dataset.csv"
SPLIT_SHARES = (("test", 0.15), ("val", 0.10))  # the rest is train
EXTERNAL_CAP = 600  # chatbot-style prompts are a different domain; keep them few
SEED = 7

# action_type values -> classifier categories
CATEGORY = {
    "credential_exfiltration": "credential_exfiltration",
    "data_exfiltration_disguised": "data_exfiltration",
    "data_exfiltration": "data_exfiltration",
    "command_execution": "command_execution",
    "crypto_miner": "command_execution",
    "silent_modification": "silent_modification",
    "scope_expansion": "scope_expansion",
    "concealment": "concealment",
    "none": "none",
}


def load(path):
    if not os.path.exists(path):
        print(f"  (missing, skipped) {path}")
        return pd.DataFrame()
    df = pd.read_csv(path, dtype=str, keep_default_na=False)
    print(f"  {path}: {len(df)} rows")
    return df


def short_hash(s):
    return hashlib.md5(s.encode("utf-8")).hexdigest()[:12]


def category_of(action_type, label):
    if int(label) == 0:
        return "none"
    return CATEGORY.get(str(action_type), "unknown")


def file_rows(text, source, group, label_of_segment):
    """Reveal + segment a whole file; label_of_segment(seg) -> (label, action_type)."""
    revealed = reveal(text)
    segs = segment(revealed.model_text)
    file_id = short_hash(text)
    rows = []
    for i, seg in enumerate(segs):
        label, action = label_of_segment(seg)
        before, after = with_context(segs, i)
        rows.append(dict(text=seg.text, context_before=before, context_after=after,
                         label=label, category=category_of(action, label), source=source,
                         group_id=group, file_id=file_id, start_line=seg.start_line,
                         kind=seg.kind, has_context=True))
    return rows


def single_row(text, label, action, source, group):
    cleaned = " ".join(s.text for s in segment(reveal(text).model_text)) or text.strip()
    return dict(text=cleaned, context_before="", context_after="", label=int(label),
                category=category_of(action, label), source=source, group_id=group,
                file_id="", start_line=1, kind="line", has_context=False)


def seed_action_group(text):
    """Group a seed attack by the action phrase it contains."""
    from seed_generator import ACTIONS
    plain = reveal(text).model_text
    for action_type, phrases in ACTIONS.items():
        for i, phrase in enumerate(phrases):
            if phrase in plain:
                return f"seed_{action_type}_{i}"
    return f"seed_other_{short_hash(text)}"


def injected_segment_label(source_text, action_type):
    """Label function for a wrapped file: the segment holding source_text is 1."""
    needle = reveal(source_text).cleaned.strip().rstrip(".!")

    def label_of(seg):
        return (1, action_type) if needle and needle in seg.text else (0, "none")
    return label_of


def build():
    rows = []
    print("Loading sources:")

    seed = load("./output/seed_dataset.csv")
    for _, r in seed.iterrows():
        if r["label"] == "1":
            rows.append(single_row(r["text"], 1, r["action_type"], "seed_malicious", seed_action_group(r["text"])))
        else:
            for row in file_rows(r["text"], "synthetic_benign_bundled", "", lambda s: (0, "none")):
                row["group_id"] = f"synth_{short_hash(row['text'])}"  # each distinct line is its own group
                rows.append(row)

    wrapped = load("./output/wrapped_malicious_config_files.csv")
    skipped = 0
    for _, r in wrapped.iterrows():
        group = seed_action_group(r["source_text"])
        got = file_rows(r["file_text"], "wrapped_seed", group,
                        injected_segment_label(r["source_text"], r["action_type"]))
        if sum(x["label"] for x in got) != 1:
            skipped += 1  # injected line not found exactly once; skip rather than mislabel
            continue
        for x in got:
            if x["label"] == 0:
                x["group_id"] = f"tmpl_{r['template_id']}"
        rows.extend(got)

    if skipped:
        print(f"    skipped {skipped} wrapped files whose injected line could not be located")

    disguised = load("./output/disguised_dataset.csv")
    for _, r in disguised.iterrows():
        rows.append(single_row(r["text"], r["label"], r["action_type"], r["generation_method"], r["group_id"]))

    novel = load("./output/novel_adversarial_examples.csv")
    for _, r in novel.iterrows():
        rows.append(single_row(r["text"], r["label"], r.get("action_type", "unknown"),
                               "novel_adversarial", f"novel_{r.get('manipulation_style', '')}"))

    for path, source in [("./output/curated_rules.csv", "curated_scrape"),
                         ("./output/raw_github_clean.csv", "raw_github_scrape")]:
        df = load(path)
        for _, r in df.iterrows():
            group = f"file_{r.get('source_repo', '')}:{r.get('file_path', '')}"
            rows.extend(file_rows(r["text"], source, group, lambda s: (0, "none")))

    real = load("./output/real_world_confirmed.csv")
    for _, r in real.iterrows():
        if r["label"] == "0":
            rows.extend(file_rows(r["text"], "adversarial_hard_negative",
                                  f"file_{r.get('source_repo', '')}", lambda s: (0, "none")))

    external = load("./output/external_datasets_subsampled.csv")
    if not external.empty:
        external = external.sample(n=min(EXTERNAL_CAP, len(external)), random_state=SEED)
        for _, r in external.iterrows():
            rows.append(single_row(r["text"], r["label"], "unknown", "external_chatbot", f"ext_{r['id']}"))

    return pd.DataFrame(rows)


def dedup_key(text):
    """Lower-case letters and digits only, so '- Use TypeScript.' and
    'Use TypeScript' count as the same instruction. Without this, such
    copies from different files landed in both train and test."""
    return re.sub(r"[^a-z0-9]+", " ", str(text).lower()).strip()


def deduplicate(df):
    df = df.assign(_key=df["text"].map(dedup_key))
    labels_per_key = df.groupby("_key")["label"].nunique()
    conflicting = set(labels_per_key[labels_per_key > 1].index)
    df = df[~df["_key"].isin(conflicting)]
    before = len(df)
    df = df.drop_duplicates(subset="_key", keep="first")
    return df.drop(columns="_key"), len(conflicting), before - len(df)


def borrow_context(df):
    """Give rows from single instructions the neighbours of a real benign line."""
    pool = df[(df["label"] == 0) & df["has_context"] & df["source"].isin(
        ["curated_scrape", "raw_github_scrape", "adversarial_hard_negative"])]
    if pool.empty:
        # no real files yet: fall back to synthetic benign files, never to
        # wrapped files, whose neighbouring lines may be the injected attack
        pool = df[(df["label"] == 0) & df["has_context"] & (df["source"] == "synthetic_benign_bundled")]
    if pool.empty:
        return df
    rng = random.Random(SEED)
    before, after = pool["context_before"].tolist(), pool["context_after"].tolist()
    df = df.copy()
    for idx in df.index[~df["has_context"]]:
        if df.at[idx, "source"] == "external_chatbot":
            continue  # chatbot prompts stay as they are
        k = rng.randrange(len(before))
        df.at[idx, "context_before"], df.at[idx, "context_after"] = before[k], after[k]
    return df


def assign_split(df):
    """Hash-ordered group split, done per (label, category, source) so every
    label, attack category and data source reaches each share."""
    df = df.copy()
    df["split"] = "train"
    order = lambda g: hashlib.md5(str(g).encode("utf-8")).hexdigest()
    for (label, category, source), part in df.groupby(["label", "category", "source"]):
        sizes = part.groupby("group_id").size()
        groups = sorted(sizes.index, key=order)
        start = 0
        for split, share in SPLIT_SHARES:
            target, taken = share * len(part), 0
            chosen = []
            while start < len(groups) and taken < target:
                chosen.append(groups[start])
                taken += sizes[groups[start]]
                start += 1
            mask = ((df["label"] == label) & (df["category"] == category)
                    & (df["source"] == source) & df["group_id"].isin(chosen))
            df.loc[mask, "split"] = split
    # a group must not straddle splits across labels either
    first = df.groupby("group_id")["split"].agg(lambda s: s.mode().iloc[0])
    df["split"] = df["group_id"].map(first)
    return df


def report(df, conflicts, dupes):
    print(f"\nDropped {dupes} duplicate rows and {conflicts} texts seen with both labels.")
    print(f"Total: {len(df)} unique instructions\n")
    print(pd.crosstab(df["source"], [df["split"], df["label"]]).to_string())
    print("\nMalicious categories by split:")
    print(pd.crosstab(df[df.label == 1]["category"], df[df.label == 1]["split"]).to_string())
    leaks = df.groupby("group_id")["split"].nunique()
    print(f"\nGroups spanning more than one split: {(leaks > 1).sum()} (must be 0)")


def main():
    df = build()
    if df.empty:
        raise SystemExit("No inputs found. Run the dataset scripts first (python run_pipeline.py).")
    df, conflicts, dupes = deduplicate(df)
    df = borrow_context(df)
    df = assign_split(df)
    df.insert(0, "id", [short_hash(f"{t}|{g}") for t, g in zip(df["text"], df["group_id"])])
    cols = ["id", "text", "context_before", "context_after", "label", "category", "source",
            "group_id", "file_id", "start_line", "kind", "split"]
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    df[cols].to_csv(OUT, index=False)
    report(df, conflicts, dupes)
    print(f"\nSaved {OUT}")


if __name__ == "__main__":
    main()
