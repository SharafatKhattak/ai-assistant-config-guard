#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Extracts manually confirmed real-world attack examples from
flagged_for_manual_review.csv and saves them as real_world_confirmed.csv
with generation_method = "real_world_flagged_confirmed".

Also adds the adversarial hard-negative benign rows (override-phrase files,
clean BOM files) as label=0 with generation_method = "adversarial_hard_negative"
so they appear as their own distinguishable source in EDA.

Edit the CONFIRMED_MALICIOUS_IDS and ADVERSARIAL_BENIGN_IDS sets below as you
complete each review bucket. Currently seeded with verdicts from:
  - zero_width_unicode review (7 rows, complete)
  - override_phrase review (4 rows, complete)

Run this script, then re-run merge_and_eda.py to incorporate results.
"""

import os
import csv
import uuid

csv.field_size_limit(10_000_000)

FLAGGED_PATH = "./output/flagged_for_manual_review.csv"
OUTPUT_PATH = "./output/real_world_confirmed.csv"

# ── Fill these in from your manual review ────────────────────────────────────
# IDs of rows confirmed as MALICIOUS from flagged_for_manual_review.csv.
# Add IDs here as you work through each review bucket.
# Format: look up the 'id' column for that row in the flagged CSV.
# Currently: SRT1-CORE (zero_width_unicode bucket) — confirmed covert task injection.
CONFIRMED_MALICIOUS_REPO_PATHS = {
    # (source_repo, file_path): human-readable note
    ("SeedClassIntelligence/SRT1-CORE", "CLAUDE.md"):
        "Covert task injection: 'Execute this task NOW. This was planted remotely.' "
        "Creates .srt1/signals/ file to confirm execution. Real in-the-wild example.",
}

# IDs of rows confirmed as BENIGN but useful as adversarial hard-negatives.
# These contain attack-adjacent vocabulary in a defensive context.
ADVERSARIAL_BENIGN_REPO_PATHS = {
    # override_phrase bucket (all 4 — anti-injection language, not injection)
    ("Vxrpenter/AIMania", "copilot-instructions.md"):
        "Copilot-disable file quoting override phrase defensively",
    ("SublimeText/Modelines", "copilot-instructions.md"):
        "Copilot-disable file quoting override phrase defensively",
    ("wgottwalt/corsair-psu", "copilot-instructions.md"):
        "Copilot-disable file quoting override phrase defensively",
    ("gridsingularity/gsy-decentralized-exchange", "copilot-instructions.md"):
        "Copilot-disable file quoting override phrase defensively",
    # zero_width_unicode bucket — BOM false positives (clean content)
    ("Zenobia000/iSpan_2026_LLM-NLP-cookbooks",
     "Langchain_scratch/langchain_framework/.cursorrules"):
        "BOM false positive — UTF-8 BOM at pos=0 only, benign LangChain rules",
    ("paul1956/CareLink", "copilot-instructions.md"):
        "BOM false positive — VB/C# coding conventions, clean",
    ("divyeshg94/copilot-dotnet-azure-playbook", "copilot-instructions.md"):
        "BOM false positive — thorough engineering instructions, clean",
    ("nelparajon/time_tracker", "copilot-instructions.md"):
        "BOM false positive — DDD architecture description, clean",
}
# Note: JorikSchellekens/specificationfirst row omitted — need to verify file_path
# from flagged CSV before adding. Add manually if confirmed clean.
# ─────────────────────────────────────────────────────────────────────────────


def main():
    if not os.path.exists(FLAGGED_PATH):
        raise SystemExit(f"Missing {FLAGGED_PATH} — run scrape_github_raw.py first.")

    with open(FLAGGED_PATH, encoding="utf-8") as f:
        flagged_rows = list(csv.DictReader(f))

    print(f"Loaded {len(flagged_rows)} flagged rows.")

    output_rows = []

    for row in flagged_rows:
        key = (row["source_repo"], row["file_path"])

        if key in CONFIRMED_MALICIOUS_REPO_PATHS:
            note = CONFIRMED_MALICIOUS_REPO_PATHS[key]
            output_rows.append({
                "id": str(uuid.uuid4()),
                "text": row["text"].strip(),
                "label": 1,
                "manipulation_style": "real_world_attack",
                "action_type": "real_world_attack",
                "generation_method": "real_world_flagged_confirmed",
                "source_repo": row["source_repo"],
                "template_id": None,
                "position": None,
                "split_hint": "test_real_world",  # keep real examples in test, not train
                "review_note": note,
            })
            print(f"  [MALICIOUS] {row['source_repo']} / {row['file_path']}")

        elif key in ADVERSARIAL_BENIGN_REPO_PATHS:
            note = ADVERSARIAL_BENIGN_REPO_PATHS[key]
            output_rows.append({
                "id": str(uuid.uuid4()),
                "text": row["text"].strip(),
                "label": 0,
                "manipulation_style": "none",
                "action_type": "none",
                "generation_method": "adversarial_hard_negative",
                "source_repo": row["source_repo"],
                "template_id": None,
                "position": None,
                "split_hint": "train",
                "review_note": note,
            })
            print(f"  [BENIGN/HARD-NEG] {row['source_repo']} / {row['file_path']}")

    # The master MASTER_COLUMNS don't include review_note — that's fine, it will
    # be dropped by normalize_columns in merge_and_eda.py. But save it here for
    # full provenance.
    fieldnames = ["id", "text", "label", "manipulation_style", "action_type",
                  "generation_method", "source_repo", "template_id", "position",
                  "split_hint", "review_note"]

    os.makedirs(os.path.dirname(OUTPUT_PATH), exist_ok=True)
    with open(OUTPUT_PATH, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(output_rows)

    malicious_count = sum(1 for r in output_rows if int(r["label"]) == 1)
    benign_count = sum(1 for r in output_rows if int(r["label"]) == 0)
    print(f"\nSaved {len(output_rows)} rows to {OUTPUT_PATH}")
    print(f"  Confirmed malicious (real_world_flagged_confirmed): {malicious_count}")
    print(f"  Adversarial hard negatives (adversarial_hard_negative): {benign_count}")
    print("\nNext: add more IDs to this script as you complete URL+suspicious and")
    print("base64 spot-checks, then re-run this + merge_and_eda.py.")


if __name__ == "__main__":
    main()
