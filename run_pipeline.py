#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Runs the dataset pipeline end to end, in the order the scripts depend on
each other. Produces ./output/ai_config_guard_dataset.csv (one row per
file) and ./output/line_dataset.csv (one row per instruction).

Usage:
    python run_pipeline.py              # run every step
    python run_pipeline.py --offline    # skip the steps that download data
    python run_pipeline.py --list       # show the steps without running them

scrape_github_raw.py needs a GITHUB_TOKEN environment variable; without one
that step is skipped. build_real_world_confirmed.py is skipped when
./output/flagged_for_manual_review.csv does not exist yet.
"""

import argparse
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))

# (script, downloads data?, why it runs here)
STEPS = [
    ("seed_generator.py", False, "hand-authored malicious + synthetic benign rows"),
    ("disguised_attack_generator.py", False, "disguised attacks + hard negatives, one line each"),
    ("scrape_curated_rules.py", True, "benign files from curated rule collections"),
    ("scrape_github_raw.py", True, "benign files from GitHub code search + review queue"),
    ("existing_dataset_loader.py", True, "external HuggingFace prompt-injection datasets"),
    ("wrap_in_config_files.py", False, "embed seed attacks in realistic config files"),
    ("merge_and_eda.py", False, "first merge; writes the subsampled external CSV"),
    ("wrap_external_malicious.py", False, "embed external attacks in config files"),
    ("build_real_world_confirmed.py", False, "manually reviewed real-world rows"),
    ("merge_and_eda.py", False, "final merge with every source"),
    ("novel_adversarial_examples.py", False, "hand-written attacks in new styles"),
    ("merge_new_data.py", False, "add novel examples with a held-out test split"),
    ("build_line_dataset.py", False, "one row per instruction, split by group"),
]


def skip_reason(script, offline, downloads):
    if offline and downloads:
        return "--offline"
    if script == "scrape_github_raw.py" and not os.environ.get("GITHUB_TOKEN"):
        return "GITHUB_TOKEN is not set"
    if script == "build_real_world_confirmed.py" and not os.path.exists(
        os.path.join(ROOT, "output", "flagged_for_manual_review.csv")
    ):
        return "output/flagged_for_manual_review.csv not found"
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    parser.add_argument("--offline", action="store_true",
                        help="skip steps that download data")
    parser.add_argument("--list", action="store_true",
                        help="list the steps and exit")
    args = parser.parse_args()

    if args.list:
        for i, (script, downloads, why) in enumerate(STEPS, 1):
            tag = " [downloads]" if downloads else ""
            print(f"{i:2}. {script}{tag} - {why}")
        return

    for i, (script, downloads, why) in enumerate(STEPS, 1):
        reason = skip_reason(script, args.offline, downloads)
        header = f"[{i}/{len(STEPS)}] {script}"
        if reason:
            print(f"\n{header}: skipped ({reason})")
            continue
        print(f"\n{header}: {why}")
        result = subprocess.run([sys.executable, script], cwd=ROOT)
        if result.returncode != 0:
            sys.exit(f"\n{script} failed with exit code {result.returncode}; stopping.")

    print("\nDone: ./output/ai_config_guard_dataset.csv and ./output/line_dataset.csv")


if __name__ == "__main__":
    main()
