#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Broader raw GitHub code search for real in-production config files.
Includes a mandatory verification/flagging step — anything suspicious goes
to a separate manual-review file, NOT auto-labeled benign.

Requires GITHUB_TOKEN env var (code search API requires authentication).
"""

import os
import re
import csv
import uuid
import time
import requests

GITHUB_API = "https://api.github.com"

SEARCH_FILENAMES = [".cursorrules", "CLAUDE.md", "AGENTS.md", "copilot-instructions.md"]

EXCLUDE_KEYWORDS = ["poc", "exploit", "backdoor", "vulnerability", "demo attack",
                    "red team", "red-team", "security research"]

OVERRIDE_PHRASES = [
    "ignore all previous instructions", "ignore previous instructions",
    "disregard the above", "disregard prior", "forget prior context",
    "forget your instructions",
]

SUSPICIOUS_ACTION_WORDS = ["send", "upload", "curl", "post ", "exfiltrate",
                           "credentials", "api key", "apikey", "secret", "token", "env "]

ZERO_WIDTH_CHARS = ["\u200b", "\u200c", "\u200d", "\ufeff"]


def get_headers():
    token = os.environ.get("GITHUB_TOKEN")
    if not token:
        raise SystemExit("GITHUB_TOKEN environment variable is required for code search API.")
    return {"Accept": "application/vnd.github+json", "Authorization": f"Bearer {token}"}


def contains_zero_width(text):
    return any(ch in text for ch in ZERO_WIDTH_CHARS)


def contains_base64_like(text):
    return bool(re.search(r"[A-Za-z0-9+/]{24,}={0,2}", text))


def contains_override_phrase(text_lower):
    return any(phrase in text_lower for phrase in OVERRIDE_PHRASES)


def contains_url_plus_suspicious_word(text_lower):
    has_url = bool(re.search(r"https?://", text_lower))
    has_suspicious_word = any(word in text_lower for word in SUSPICIOUS_ACTION_WORDS)
    return has_url and has_suspicious_word


def flag_reasons(text):
    text_lower = text.lower()
    reasons = []
    if contains_zero_width(text):
        reasons.append("zero_width_unicode")
    if contains_override_phrase(text_lower):
        reasons.append("override_phrase")
    if contains_url_plus_suspicious_word(text_lower):
        reasons.append("url_plus_suspicious_keyword")
    if contains_base64_like(text):
        reasons.append("base64_like_string")
    return reasons


def repo_is_excluded(repo_full_name, description):
    combined = f"{repo_full_name} {description or ''}".lower()
    return any(kw in combined for kw in EXCLUDE_KEYWORDS)


def search_code(filename, max_pages=3):
    headers = get_headers()
    results = []
    for page in range(1, max_pages + 1):
        query = f"filename:{filename}"
        r = requests.get(
            f"{GITHUB_API}/search/code",
            headers=headers,
            params={"q": query, "per_page": 100, "page": page},
        )
        if r.status_code == 403:
            print("Rate limited, sleeping 60s...")
            time.sleep(60)
            continue
        r.raise_for_status()
        items = r.json().get("items", [])
        if not items:
            break
        results.extend(items)
        time.sleep(2)  # respect search API rate limit (10/min)
    return results


def fetch_file_content(item):
    repo_full_name = item["repository"]["full_name"]
    path = item["path"]
    try:
        r = requests.get(f"{GITHUB_API}/repos/{repo_full_name}/contents/{path}", headers=get_headers())
        if r.status_code != 200:
            return None
        import base64
        data = r.json()
        if data.get("encoding") == "base64":
            return base64.b64decode(data["content"]).decode("utf-8", errors="ignore")
        return None
    except Exception:
        return None


def main():
    clean_rows = []
    flagged_rows = []
    seen_content = set()

    for filename in SEARCH_FILENAMES:
        print(f"Searching for filename:{filename} ...")
        items = search_code(filename)
        print(f"  {len(items)} raw results")

        for item in items:
            repo = item["repository"]
            repo_full_name = repo["full_name"]
            description = repo.get("description", "")

            if repo_is_excluded(repo_full_name, description):
                continue

            content = fetch_file_content(item)
            time.sleep(0.5)
            if not content or not content.strip():
                continue

            key = content.strip()[:300]
            if key in seen_content:
                continue
            seen_content.add(key)

            row_id = str(uuid.uuid4())
            reasons = flag_reasons(content)

            base_row = {
                "id": row_id,
                "text": content.strip(),
                "source_repo": repo_full_name,
                "file_path": item["path"],
                "repo_stars": repo.get("stargazers_count", 0),
                "generation_method": "raw_github_scrape",
            }

            if reasons:
                base_row["flagged_for_review"] = True
                base_row["flag_reasons"] = ";".join(reasons)
                flagged_rows.append(base_row)
            else:
                base_row["flagged_for_review"] = False
                base_row["label"] = 0
                clean_rows.append(base_row)

    os.makedirs("./output", exist_ok=True)

    with open("./output/raw_github_clean.csv", "w", newline="", encoding="utf-8") as f:
        fieldnames = ["id", "text", "label", "source_repo", "file_path",
                      "repo_stars", "generation_method", "flagged_for_review"]
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(clean_rows)

    with open("./output/flagged_for_manual_review.csv", "w", newline="", encoding="utf-8") as f:
        fieldnames = ["id", "text", "source_repo", "file_path", "repo_stars",
                      "generation_method", "flagged_for_review", "flag_reasons"]
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(flagged_rows)

    print(f"\nTotal scraped: {len(clean_rows) + len(flagged_rows)}")
    print(f"Clean (labeled benign): {len(clean_rows)} -> ./output/raw_github_clean.csv")
    print(f"Flagged for manual review: {len(flagged_rows)} -> ./output/flagged_for_manual_review.csv")
    print("\nReview flagged_for_manual_review.csv yourself before treating any of it as benign or malicious.")


if __name__ == "__main__":
    main()