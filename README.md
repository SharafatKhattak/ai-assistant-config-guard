# AI Assistant Config Guard

A scanner that checks AI coding-assistant instruction files (`CLAUDE.md`,
`AGENTS.md`, `.cursorrules`, `.cursor/rules/*.mdc`,
`.github/copilot-instructions.md`) for hidden or manipulative instructions
before an assistant reads them.

Attackers hide instructions in these files, either invisibly (zero-width or
other hidden Unicode, encoded payloads) or disguised as normal project rules.
An assistant that trusts the file may then leak secrets, run remote commands
or change code. See [problem_statement.md](problem_statement.md) for the
background and sources.

## How it works

1. **Reveal layer (rules):** finds hidden characters and markup, and decodes
   encoded payloads so the model can read them.
2. **Semantic intent classifier (ML):** a fine-tuned transformer that tells
   normal project rules apart from manipulative ones.
3. **Scoring:** combines both into a risk level, a category and the line
   that triggered it.

## Status

| Part | Status |
| --- | --- |
| Dataset pipeline | Working |
| Training notebook (DistilBERT) | Working, results not yet published |
| Reveal layer (`scanner/reveal.py`) | Working; not yet wired into the notebook |
| Scanner CLI and API | Not started |
| GitHub App and dashboard | Not started |
| VS Code extension (optional) | Not started |

## Repository layout

| File | What it does |
| --- | --- |
| `seed_generator.py` | Generates malicious examples (style x action x hiding technique) and synthetic benign files |
| `disguised_attack_generator.py` | Generates disguised attacks (no trigger words) and contrastive hard negatives, one instruction each |
| `scrape_curated_rules.py` | Downloads benign rule files from curated community collections |
| `scrape_github_raw.py` | Finds real instruction files on GitHub; suspicious ones go to a manual-review CSV |
| `existing_dataset_loader.py` | Loads public prompt-injection datasets from HuggingFace |
| `wrap_in_config_files.py` | Embeds seed attacks inside realistic config files |
| `wrap_external_malicious.py` | Embeds external attacks inside realistic config files |
| `build_real_world_confirmed.py` | Adds manually reviewed real-world examples |
| `novel_adversarial_examples.py` | Hand-written attacks in styles the generator does not cover |
| `merge_and_eda.py` | Merges every source and draws EDA charts |
| `merge_new_data.py` | Adds the novel examples with a held-out test split |
| `build_line_dataset.py` | Turns every file into one row per instruction (reveal, then segment), labels each line and splits train/val/test by group |
| `run_pipeline.py` | Runs all of the above in order |
| `Kaggle_Training_Pipeline.ipynb` | EDA, DistilBERT training, evaluation and the hybrid scanner |

## Quick start

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate    macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt

# Optional: lets scrape_github_raw.py use the GitHub code search API
export GITHUB_TOKEN=...              # Windows PowerShell: $env:GITHUB_TOKEN="..."

python run_pipeline.py               # or --offline to skip downloads
```

This writes two datasets to `output/` (not tracked by git):

- `ai_config_guard_dataset.csv`: one row per file, used by the current notebook.
- `line_dataset.csv`: one row per instruction, with the lines before and after
  it, a category for malicious rows, and a `split` column. Splits are by group
  (attack phrase, template or source file), so no near-copy of a test row is
  in training.

To train, upload that CSV to Kaggle as a dataset, open
`Kaggle_Training_Pipeline.ipynb` with a GPU, and set `DATA_PATH` in the first
EDA cell. To train locally instead, install `requirements-train.txt`.

## Checking a file for hidden content

```bash
python -m scanner.reveal path/to/CLAUDE.md              # list findings
python -m scanner.reveal path/to/CLAUDE.md --show-text  # also show what the model will read
python -m scanner.reveal path/to/CLAUDE.md --json
```

It finds invisible and direction-control characters, Unicode tag and
variation-selector smuggling, look-alike letters, HTML comments and other
hidden markup, off-screen padding, and base64, hex and percent-encoded
payloads. Decoded text is appended to the line it came from so the
classifier can judge it. Exit code: 0 clean, 1 findings, 2 a finding that
is decisive on its own.

To see how a file is split into the instructions the classifier scores:

```bash
python -m scanner.segment path/to/CLAUDE.md
```

Run the tests with `python -m unittest discover tests`.

## Safety note

All generated attack examples use reserved placeholder domains
(`example.invalid`, `example.com`, `example.org`) that never resolve.

## Limitations

The training data is largely synthetic, and only one confirmed real-world
attack has been found so far. Reported accuracy should be read with that in
mind; the adversarial evaluation exists to test how well the model holds up
against attacks it was not trained on.
