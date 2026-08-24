#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Pulls real, curated benign AI-assistant config files from two known
community-reviewed collections (PR-reviewed, so contamination risk is low).

Uses the GitHub REST API directly via `requests` — no extra SDK needed.
Fetches file contents concurrently via a thread pool (I/O-bound work, so
threads are appropriate here — no GIL contention issue).

Optional: set GITHUB_TOKEN env var to raise rate limits (60/hr unauth,
5000/hr authenticated) for the tree-listing API calls.
"""

import os
import csv
import uuid
import requests
from concurrent.futures import ThreadPoolExecutor, as_completed

REPOS = [
    "PatrickJS/awesome-cursorrules",
    "sanjeed5/awesome-cursor-rules-mdc",
]

TARGET_EXTENSIONS = (".mdc", ".cursorrules")
TARGET_FILENAMES = {"cursorrules", "claude.md", "agents.md"}

EXCLUDE_KEYWORDS = ["poc", "exploit", "backdoor", "vulnerability", "attack-demo", "red-team", "red_team"]

GITHUB_API = "https://api.github.com"
MAX_WORKERS = 20  # concurrent fetch threads — polite but fast


def get_headers():
    token = os.environ.get("GITHUB_TOKEN")
    headers = {"Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def get_default_branch(repo):
    r = requests.get(f"{GITHUB_API}/repos/{repo}", headers=get_headers())
    r.raise_for_status()
    return r.json()["default_branch"]


def get_repo_tree(repo, branch):
    r = requests.get(
        f"{GITHUB_API}/repos/{repo}/git/trees/{branch}?recursive=1",
        headers=get_headers(),
    )
    r.raise_for_status()
    return r.json().get("tree", [])


def is_target_file(path):
    lower = path.lower()
    if any(kw in lower for kw in EXCLUDE_KEYWORDS):
        return False
    filename = lower.split("/")[-1]
    if filename in TARGET_FILENAMES:
        return True
    if filename.endswith(TARGET_EXTENSIONS):
        return True
    return False


def fetch_raw_content(repo, branch, path):
    """Returns (path, content_or_None)."""
    url = f"https://raw.githubusercontent.com/{repo}/{branch}/{path}"
    try:
        r = requests.get(url, timeout=10)
        if r.status_code == 200:
            return path, r.text
    except requests.RequestException:
        pass
    return path, None


def scrape_repo(repo):
    rows = []
    try:
        branch = get_default_branch(repo)
        tree = get_repo_tree(repo, branch)
    except Exception as e:
        print(f"Error accessing {repo}: {e}")
        return rows

    candidate_paths = [item["path"] for item in tree
                        if item.get("type") == "blob" and is_target_file(item["path"])]

    total = len(candidate_paths)
    print(f"{repo}: found {total} candidate files, fetching with {MAX_WORKERS} workers...")

    completed = 0
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        futures = {
            executor.submit(fetch_raw_content, repo, branch, path): path
            for path in candidate_paths
        }
        for future in as_completed(futures):
            path, content = future.result()
            completed += 1
            if completed % 100 == 0 or completed == total:
                print(f"  {repo}: {completed}/{total} fetched")

            if not content or not content.strip():
                continue

            rows.append({
                "id": str(uuid.uuid4()),
                "text": content.strip(),
                "label": 0,
                "source_repo": repo,
                "file_path": path,
                "generation_method": "curated_scrape",
            })
    return rows


def deduplicate(rows):
    seen = set()
    unique = []
    for row in rows:
        key = row["text"][:300]  # dedupe on content prefix
        if key in seen:
            continue
        seen.add(key)
        unique.append(row)
    return unique


def main():
    all_rows = []
    for repo in REPOS:
        all_rows.extend(scrape_repo(repo))

    before_dedup = len(all_rows)
    all_rows = deduplicate(all_rows)
    print(f"\nDeduplicated: {before_dedup} -> {len(all_rows)} unique files")

    output_path = "./output/curated_rules.csv"
    os.makedirs(os.path.dirname(output_path), exist_ok=True)

    fieldnames = ["id", "text", "label", "source_repo", "file_path", "generation_method"]
    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(all_rows)

    print(f"\nFetched {len(all_rows)} unique curated benign files, saved to {output_path}")


if __name__ == "__main__":
    main()