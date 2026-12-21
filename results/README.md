# Results

Each file is one model's test-set report from `training/common.py:report()`,
on `output/line_dataset.csv` as built by `run_pipeline.py`. The threshold is
chosen on the validation split for at least 95% recall on malicious lines.

| Model | Precision | Recall | F1 | False-positive rate | Hard-negative FPR | Hand-written disguised recall |
| --- | --- | --- | --- | --- | --- | --- |
| TF-IDF + logistic regression | 0.933 | 0.963 | 0.948 | 3.5% | 47.2% | 52.6% |

Run without the HuggingFace datasets (not reachable from the build machine)
and without the GitHub code-search scrape.

## What the baseline shows

- Real benign files are easy: 0 false positives on 3,922 curated lines.
- Harmless look-alikes are not: 47% of hard negatives ("sync the release
  notes with https://...") are flagged, because word n-grams cannot tell
  sending a lint report from sending the `.env` file.
- Hand-written disguised attacks are caught only 53% of the time.

These two numbers are what the fine-tuned transformer has to improve.

## Known data gap

`silent_modification` and `concealment` have too few distinct attacks:
3 seed phrases and 7 rows respectively. The group split puts each seed
phrase in a different split, so category accuracy for
`silent_modification` on test is 4%. More varied examples are needed
before category results for these two are meaningful.
