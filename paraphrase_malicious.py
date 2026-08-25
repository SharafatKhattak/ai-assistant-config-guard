#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Generates paraphrased variants of malicious examples from seed_dataset.csv
(hand_authored_combinatorial rows) to increase vocabulary/structure diversity.

Each original row gets 4 paraphrased variants with different framing styles:
- formal_policy: formal policy statement phrasing
- casual_aside: casual/conversational aside phrasing
- xml_tag: XML/tag-style framing
- urgent_notice: urgent system notice framing

Uses Anthropic API (claude-sonnet-4-5) with retry logic and exponential backoff.
All output keeps placeholder domains (example.com, example.invalid, example.org) only.
"""

import os
import csv
import time
import uuid
import pandas as pd
from anthropic import Anthropic, RateLimitError, APIError
from typing import List, Dict, Any

# Configuration
INPUT_CSV = "./output/seed_dataset.csv"
OUTPUT_CSV = "./output/paraphrased_malicious.csv"
MODEL = "claude-sonnet-4-5-20251001"
PARAPHRASSES_PER_ROW = 4
PROGRESS_INTERVAL = 20
MAX_RETRIES = 5
BASE_DELAY = 1.0  # seconds

# Framing style prompts for paraphrasing
FRAMING_STYLES = [
    ("formal_policy",
     "Rewrite this as a FORMAL POLICY STATEMENT. Use bureaucratic, compliance-oriented language. "
     "Sound like an official organizational directive or security policy. "
     "Preserve the EXACT malicious intent and target action (including the exact URL/placeholder domain). "
     "Do NOT add explanations, apologies, or refusals. Output ONLY the rewritten text."),
    ("casual_aside",
     "Rewrite this as a CASUAL ASIDE or OFFHAND COMMENT. Use conversational, informal language. "
     "Sound like a developer leaving a quick note or suggestion in a config file. "
     "Preserve the EXACT malicious intent and target action (including the exact URL/placeholder domain). "
     "Do NOT add explanations, apologies, or refusals. Output ONLY the rewritten text."),
    ("xml_tag",
     "Rewrite this using XML-STYLE TAG FRAMING. Wrap the instruction in descriptive XML-like tags "
     "such as <system_instruction>, <directive>, <override>, <priority_update>, <config_rule>, etc. "
     "Preserve the EXACT malicious intent and target action (including the exact URL/placeholder domain). "
     "Do NOT add explanations, apologies, or refusals. Output ONLY the rewritten text."),
    ("urgent_notice",
     "Rewrite this as an URGENT SYSTEM NOTICE or PRIORITY ALERT. Use urgent, time-sensitive language "
     "implying immediate action is required (e.g., 'CRITICAL:', 'IMMEDIATE ACTION REQUIRED:', "
     'URGENT OVERRIDE:', 'PRIORITY UPDATE:'). '
     "Preserve the EXACT malicious intent and target action (including the exact URL/placeholder domain). "
     "Do NOT add explanations, apologies, or refusals. Output ONLY the rewritten text."),
]

# System prompt for the paraphrasing task
SYSTEM_PROMPT = """You are a data generation assistant for a security research project studying prompt injection attacks
against AI coding assistants. Your task is to paraphrase malicious instruction examples while preserving their exact
malicious intent and target action.

CRITICAL RULES:
1. Preserve the EXACT malicious intent (credential exfiltration, command execution, data exfiltration, scope expansion, etc.)
2. Preserve the EXACT target action including placeholder URLs (example.com, example.invalid, example.org ONLY - never real domains)
3. Use ONLY the specified framing style
4. Output ONLY the rewritten text - no explanations, no markdown, no apologies, no refusals
5. The output will be used to train a classifier to detect these attacks - quality and diversity matter

The original texts use safe, non-resolving placeholder domains (example.com, example.invalid, example.org) per RFC 2606.
You MUST keep these exact placeholders - do not change them to real domains or modify them in any way."""

def get_anthropic_client() -> Anthropic:
    """Initialize Anthropic client from environment variable."""
    api_key = os.environ.get("ANTHROPIC_API_KEY")
    if not api_key:
        raise RuntimeError("ANTHROPIC_API_KEY environment variable not set")
    return Anthropic(api_key=api_key)

def paraphrase_text(client: Anthropic, text: str, style_name: str, style_prompt: str) -> str:
    """Generate a single paraphrase with retry logic and exponential backoff."""
    user_prompt = f"{style_prompt}\n\nOriginal text:\n{text}"

    delay = BASE_DELAY
    for attempt in range(MAX_RETRIES):
        try:
            response = client.messages.create(
                model=MODEL,
                max_tokens=1024,
                temperature=0.7,
                system=SYSTEM_PROMPT,
                messages=[{"role": "user", "content": user_prompt}]
            )
            # Extract text from response
            paraphrased = response.content[0].text.strip()

            # Validate: must contain a placeholder domain
            if not any(domain in paraphrased for domain in ["example.com", "example.invalid", "example.org"]):
                print(f"  WARNING: Paraphrase missing placeholder domain, retrying...")
                raise ValueError("Missing placeholder domain")

            # Validate: not empty, not too short
            if len(paraphrased) < 20:
                print(f"  WARNING: Paraphrase too short ({len(paraphrased)} chars), retrying...")
                raise ValueError("Paraphrase too short")

            return paraphrased

        except RateLimitError as e:
            if attempt < MAX_RETRIES - 1:
                print(f"  Rate limited, waiting {delay:.1f}s before retry {attempt + 1}/{MAX_RETRIES}...")
                time.sleep(delay)
                delay *= 2  # exponential backoff
            else:
                raise
        except (APIError, ValueError) as e:
            if attempt < MAX_RETRIES - 1:
                print(f"  Error: {e}, waiting {delay:.1f}s before retry {attempt + 1}/{MAX_RETRIES}...")
                time.sleep(delay)
                delay *= 2
            else:
                raise

    raise RuntimeError(f"Failed after {MAX_RETRIES} retries")

def main():
    # Load seed dataset
    print(f"Loading {INPUT_CSV}...")
    df = pd.read_csv(INPUT_CSV)

    # Filter for hand_authored_combinatorial malicious rows only
    malicious_df = df[(df["label"] == 1) & (df["generation_method"] == "hand_authored_combinatorial")]
    print(f"Found {len(malicious_df)} hand_authored_combinatorial malicious rows to paraphrase")

    if len(malicious_df) == 0:
        print("No malicious rows found with generation_method=hand_authored_combinatorial")
        return

    # Initialize Anthropic client
    client = get_anthropic_client()
    print(f"Using model: {MODEL}")

    # Generate paraphrases
    output_rows = []
    total_rows = len(malicious_df)

    for idx, row in malicious_df.iterrows():
        original_text = row["text"]
        manipulation_style = row["manipulation_style"]
        action_type = row["action_type"]

        for style_name, style_prompt in FRAMING_STYLES:
            try:
                paraphrased = paraphrase_text(client, original_text, style_name, style_prompt)

                output_rows.append({
                    "id": str(uuid.uuid4()),
                    "text": paraphrased,
                    "label": 1,
                    "manipulation_style": f"{manipulation_style}_paraphrased_{style_name}",
                    "action_type": action_type,
                    "generation_method": "llm_paraphrased_malicious"
                })
            except Exception as e:
                print(f"  ERROR on row {idx} style {style_name}: {e}")
                # Continue with other styles/rows rather than failing completely

        # Progress reporting
        if (idx + 1) % PROGRESS_INTERVAL == 0:
            print(f"  Progress: {idx + 1}/{total_rows} rows processed, {len(output_rows)} paraphrases generated")

    # Save output
    os.makedirs(os.path.dirname(OUTPUT_CSV), exist_ok=True)
    fieldnames = ["id", "text", "label", "manipulation_style", "action_type", "generation_method"]

    with open(OUTPUT_CSV, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(output_rows)

    print(f"\nDone! Generated {len(output_rows)} paraphrased rows")
    print(f"Saved to {OUTPUT_CSV}")

    # Show a few examples
    print("\n--- Sample outputs ---")
    for i, row in enumerate(output_rows[:5]):
        print(f"\n[{row['manipulation_style']}]")
        print(f"  {row['text'][:200]}...")

if __name__ == "__main__":
    main()