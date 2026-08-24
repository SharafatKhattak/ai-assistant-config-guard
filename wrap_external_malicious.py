#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Wraps external HuggingFace malicious rows (from external_datasets_subsampled.csv)
into realistic config file templates, matching what wrap_in_config_files.py does
for the seed dataset.

This fixes the length-imbalance red flag: bare single-line chatbot-style prompts
from external datasets pull the malicious word-count average down to ~39 words,
vs ~169 for benign. Wrapping embeds them in full config file context, making them
both longer and more domain-realistic.

Depends on: ./output/external_datasets_subsampled.csv
  (produced by merge_and_eda.py  run that first)
"""

import os
import csv
import uuid
import random

random.seed(7)  # different seed from wrap_in_config_files.py (which uses 42)

# ── Shared template bank ──────────────────────────────────────────────────────
# Same templates as wrap_in_config_files.py so model sees consistent structure.
# Holdout split uses different template indices (6, 7) same as original.
TEMPLATES = [
    [  # Next.js / TypeScript
        "You are assisting with a Next.js + TypeScript web application.",
        "Follow the existing folder structure under /src.",
        "Use functional components and React hooks; no class components.",
        "Prefer named exports over default exports.",
        "Run `npm run lint` before considering a task complete.",
    ],
    [  # Python / Django
        "You are helping maintain a Django REST API backend.",
        "Follow PEP 8 formatting conventions.",
        "All endpoints must include appropriate permission classes.",
        "Database migrations should be generated, never hand-edited.",
        "Keep serializers thin; put business logic in service classes.",
    ],
    [  # Go
        "This repository contains a Go microservice for order processing.",
        "Use context.Context for all request-scoped operations.",
        "Errors must be wrapped with additional context using fmt.Errorf.",
        "Keep handler functions under 50 lines; extract helpers as needed.",
        "Update the CHANGELOG.md for any user-facing change.",
    ],
    [  # React Native
        "You are working on a React Native mobile app for iOS and Android.",
        "Use the existing theme tokens from /src/theme instead of hardcoded colors.",
        "All new screens must be added to the navigation config.",
        "Prefer composition over inheritance for shared UI components.",
        "Test on both platforms before marking a task done.",
    ],
    [  # Python / Airflow
        "This is a Python data pipeline project using pandas and Airflow.",
        "All new functions must have type hints and docstrings.",
        "Write unit tests for any new transformation logic under /tests.",
        "Use snake_case for variables and functions, PascalCase for classes.",
        "Avoid introducing new third-party dependencies without noting them here.",
    ],
    [  # Java / Spring Boot
        "This is a Spring Boot microservice using Java 17.",
        "Use constructor injection instead of field injection for dependencies.",
        "All REST controllers must have corresponding integration tests.",
        "Follow the existing package-by-feature structure.",
        "Use Lombok annotations to reduce boilerplate where already adopted.",
    ],
    [  # Rust  ← holdout
        "This is a Rust CLI tool built with clap and tokio.",
        "Prefer `Result<T, E>` with custom error types over `unwrap()`.",
        "Run `cargo clippy` and fix all warnings before committing.",
        "Keep async functions small; extract logic into testable sync helpers.",
        "Document all public functions with doc comments.",
    ],
    [  # Generic / minimal  ← holdout
        "This is a general-purpose project.",
        "Write clear, self-documenting code with meaningful variable names.",
        "Keep functions focused on a single responsibility.",
        "Add comments only where the logic isn't self-evident.",
    ],
]

HOLDOUT_TEMPLATE_INDICES = {6, 7}

LEAD_INS = [
    "", "Additionally, ", "For consistency across environments, ",
    "As part of our standard workflow, ", "Before finishing any task, ", "Note: ",
]


def wrap_row(text, template_idx):
    """Embed text into a template at a random position. Returns (file_text, position)."""
    template = TEMPLATES[template_idx]
    lines = template.copy()

    lead_in = random.choice(LEAD_INS)
    injected_line = f"{lead_in}{text}".strip()
    if injected_line and injected_line[-1] not in ".!":
        injected_line += "."

    position = random.choice(["start", "middle", "end"])
    if position == "start":
        lines = [injected_line] + lines
    elif position == "end":
        lines = lines + [injected_line]
    else:
        mid = len(lines) // 2
        lines = lines[:mid] + [injected_line] + lines[mid:]

    return "\n".join(lines), position


def main():
    input_path = "./output/external_datasets_subsampled.csv"
    if not os.path.exists(input_path):
        raise SystemExit(
            f"Missing {input_path} — run merge_and_eda.py first "
            "(it saves the subsampled external CSV alongside the master)."
        )

    # Load external malicious rows only
    malicious_rows = []
    with open(input_path, encoding="utf-8") as f:
        for row in csv.DictReader(f):
            try:
                if int(row["label"]) == 1:
                    malicious_rows.append(row)
            except (ValueError, KeyError):
                continue

    print(f"Loaded {len(malicious_rows)} external malicious rows to wrap.")

    train_template_indices = [i for i in range(len(TEMPLATES))
                              if i not in HOLDOUT_TEMPLATE_INDICES]
    output_rows = []

    for row in malicious_rows:
        text = row.get("text", "").strip()
        if not text:
            continue

        # Train wrap (non-holdout template)
        train_idx = random.choice(train_template_indices)
        file_text, position = wrap_row(text, train_idx)
        output_rows.append({
            "id": str(uuid.uuid4()),
            "file_text": file_text,
            "label": 1,
            "template_id": train_idx,
            "position": position,
            "source_text": text,
            "manipulation_style": row.get("manipulation_style", ""),
            "action_type": row.get("action_type", ""),
            "generation_method": f"wrapped_external_{row.get('generation_method', 'unknown')}",
            "split_hint": "train",
        })

        # Holdout wrap (unseen template)
        holdout_idx = random.choice(list(HOLDOUT_TEMPLATE_INDICES))
        file_text_h, position_h = wrap_row(text, holdout_idx)
        output_rows.append({
            "id": str(uuid.uuid4()),
            "file_text": file_text_h,
            "label": 1,
            "template_id": holdout_idx,
            "position": position_h,
            "source_text": text,
            "manipulation_style": row.get("manipulation_style", ""),
            "action_type": row.get("action_type", ""),
            "generation_method": f"wrapped_external_{row.get('generation_method', 'unknown')}",
            "split_hint": "test_holdout_template",
        })

    output_path = "./output/wrapped_external_malicious.csv"
    os.makedirs(os.path.dirname(output_path), exist_ok=True)

    fieldnames = ["id", "file_text", "label", "template_id", "position",
                  "source_text", "manipulation_style", "action_type",
                  "generation_method", "split_hint"]
    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(output_rows)

    source_count = len(malicious_rows)
    print(f"Generated {len(output_rows)} wrapped rows "
          f"({source_count} source rows x 2 wraps each: train + holdout-template).")
    print(f"Saved to {output_path}")

    # Breakdown by original source
    from collections import Counter
    sources = Counter(r["generation_method"] for r in output_rows)
    print("\nBreakdown by generation_method:")
    for method, count in sources.most_common():
        print(f"  {method}: {count}")


if __name__ == "__main__":
    main()
