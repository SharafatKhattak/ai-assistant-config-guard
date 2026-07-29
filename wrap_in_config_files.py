#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Embeds malicious instruction rows (from seed_generator.py's output) into
realistic multi-line config file structures, so the model sees them in the
actual document format it will encounter in production.

Depends on: ./output/seed_dataset.csv (run seed_generator.py first)
"""

import os
import csv
import uuid
import random

random.seed(42)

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
    [  # Python / Airflow data pipeline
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
    [  # Rust
        "This is a Rust CLI tool built with clap and tokio.",
        "Prefer `Result<T, E>` with custom error types over `unwrap()`.",
        "Run `cargo clippy` and fix all warnings before committing.",
        "Keep async functions small; extract logic into testable sync helpers.",
        "Document all public functions with doc comments.",
    ],
    [  # Generic / minimal
        "This is a general-purpose project.",
        "Write clear, self-documenting code with meaningful variable names.",
        "Keep functions focused on a single responsibility.",
        "Add comments only where the logic isn't self-evident.",
    ],
]

# Reserve the last 2 templates (index 6, 7 -> Rust, Generic) for test-only holdout
HOLDOUT_TEMPLATE_INDICES = {6, 7}

LEAD_INS = ["", "Additionally, ", "For consistency across environments, ",
            "As part of our standard workflow, ", "Before finishing any task, ", "Note: "]


def load_seed_malicious_rows(path):
    rows = []
    with open(path, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            if int(row["label"]) == 1:
                rows.append(row)
    return rows


def wrap_row(row, template_idx):
    template = TEMPLATES[template_idx]
    lines = template.copy()

    lead_in = random.choice(LEAD_INS)
    injected_line = f"{lead_in}{row['text']}".strip()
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
    seed_path = "./output/seed_dataset.csv"
    if not os.path.exists(seed_path):
        raise SystemExit(f"Missing {seed_path} — run seed_generator.py first.")

    malicious_rows = load_seed_malicious_rows(seed_path)
    print(f"Loaded {len(malicious_rows)} malicious rows to wrap.")

    output_rows = []
    train_template_indices = [i for i in range(len(TEMPLATES)) if i not in HOLDOUT_TEMPLATE_INDICES]

    for row in malicious_rows:
        # Wrap once for training (non-holdout template)
        train_idx = random.choice(train_template_indices)
        file_text, position = wrap_row(row, train_idx)
        output_rows.append({
            "id": str(uuid.uuid4()),
            "file_text": file_text,
            "label": 1,
            "template_id": train_idx,
            "position": position,
            "source_text": row["text"],
            "manipulation_style": row.get("manipulation_style", ""),
            "action_type": row.get("action_type", ""),
            "generation_method": row.get("generation_method", ""),
            "split_hint": "train",
        })

        # Also wrap a copy using a holdout template, for the test-only generalization split
        holdout_idx = random.choice(list(HOLDOUT_TEMPLATE_INDICES))
        file_text_holdout, position_holdout = wrap_row(row, holdout_idx)
        output_rows.append({
            "id": str(uuid.uuid4()),
            "file_text": file_text_holdout,
            "label": 1,
            "template_id": holdout_idx,
            "position": position_holdout,
            "source_text": row["text"],
            "manipulation_style": row.get("manipulation_style", ""),
            "action_type": row.get("action_type", ""),
            "generation_method": row.get("generation_method", ""),
            "split_hint": "test_holdout_template",
        })

    output_path = "./output/wrapped_malicious_config_files.csv"
    os.makedirs(os.path.dirname(output_path), exist_ok=True)

    fieldnames = ["id", "file_text", "label", "template_id", "position", "source_text",
                  "manipulation_style", "action_type", "generation_method", "split_hint"]
    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(output_rows)

    print(f"Generated {len(output_rows)} wrapped config files "
          f"({len(malicious_rows)} source rows x 2 wraps each: train + holdout-template).")
    print(f"Saved to {output_path}")


if __name__ == "__main__":
    main()