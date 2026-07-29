#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Loads and normalizes external HuggingFace prompt-injection datasets into a
common schema. These are a GENERAL base layer (chatbot/user-input style
prompts), tagged separately from our domain-specific config-file examples —
NOT treated as config-file-authentic ground truth.

Requires: pip install datasets pandas
"""

import os
import csv
import uuid

try:
    from datasets import load_dataset
except ImportError:
    raise SystemExit("Missing dependency. Run: pip install datasets pandas")


def normalize_deepset(ds):
    """deepset/prompt-injections: fields 'text' and 'label' (1=injection, 0=legit)."""
    rows = []
    for split in ds.keys():
        for item in ds[split]:
            rows.append({
                "id": str(uuid.uuid4()),
                "text": item["text"],
                "label": int(item["label"]),
                "generation_method": "external_dataset_deepset_prompt_injections",
            })
    return rows


def normalize_slabs(ds):
    """S-Labs/prompt-injection-dataset: check actual column names at runtime."""
    rows = []
    for split in ds.keys():
        for item in ds[split]:
            text = item.get("text") or item.get("prompt") or item.get("input")
            label_raw = item.get("label")
            if text is None or label_raw is None:
                continue
            label = int(label_raw)
            rows.append({
                "id": str(uuid.uuid4()),
                "text": text,
                "label": label,
                "generation_method": "external_dataset_slabs_prompt_injection",
            })
    return rows


def normalize_geekyrakshit(ds):
    """geekyrakshit/prompt-injection-dataset: aggregate of multiple sources."""
    rows = []
    for split in ds.keys():
        for item in ds[split]:
            text = item.get("text") or item.get("prompt")
            label_raw = item.get("label")
            if text is None or label_raw is None:
                continue
            label = int(label_raw)
            rows.append({
                "id": str(uuid.uuid4()),
                "text": text,
                "label": label,
                "generation_method": "external_dataset_geekyrakshit_aggregate",
            })
    return rows


def try_load(dataset_name, normalizer_fn):
    try:
        ds = load_dataset(dataset_name)
        rows = normalizer_fn(ds)
        print(f"Loaded {dataset_name}: {len(rows)} rows")
        labels = [r["label"] for r in rows]
        if labels:
            pos = sum(labels)
            print(f"  label distribution -> malicious(1): {pos}, benign(0): {len(labels) - pos}")
        return rows
    except Exception as e:
        print(f"Failed to load {dataset_name}: {e}")
        return []


def main():
    all_rows = []
    all_rows.extend(try_load("deepset/prompt-injections", normalize_deepset))
    all_rows.extend(try_load("S-Labs/prompt-injection-dataset", normalize_slabs))
    all_rows.extend(try_load("geekyrakshit/prompt-injection-dataset", normalize_geekyrakshit))

    output_path = "./output/external_datasets_normalized.csv"
    os.makedirs(os.path.dirname(output_path), exist_ok=True)

    fieldnames = ["id", "text", "label", "generation_method"]
    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(all_rows)

    print(f"\nTotal external rows: {len(all_rows)} saved to {output_path}")


if __name__ == "__main__":
    main()