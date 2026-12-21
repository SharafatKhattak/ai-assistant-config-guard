#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Fine-tunes a pretrained encoder on the instruction-level dataset with two
outputs, as the scanner needs:

  1. P(malicious) for the instruction (one logit, sigmoid)
  2. the attack category (credential_exfiltration, command_execution, ...)

The category head is trained on malicious rows only, so it never has to
learn "none". The threshold for (1) is chosen on validation for 95%
recall, then the test split is reported with training/common.py, exactly
like the TF-IDF baseline.

Usage (on a GPU, e.g. Kaggle):
    python -m training.train_transformer --model deberta
    python -m training.train_transformer --model modernbert
    python -m training.train_transformer --model distilbert --epochs 2

    # any Hugging Face encoder id also works:
    python -m training.train_transformer --model microsoft/deberta-v3-small

    # CPU check of the whole loop with a tiny random model, no download:
    python -m training.train_transformer --smoke

Outputs:
    models/<name>/        backbone + tokenizer, heads.pt, meta.json
    models/<name>/model.onnx   (with --onnx)
    results/<name>.json   test report
"""

import argparse
import json
import math
import os
import random
import time

import numpy as np
import torch
from torch import nn
from transformers import AutoModel, AutoTokenizer

from training.common import (CATEGORIES, choose_threshold, load_splits, model_text,
                             print_report, report, save_report)

ATTACK_CATEGORIES = [c for c in CATEGORIES if c != "none"]
MODEL_ALIASES = {
    "deberta": "microsoft/deberta-v3-base",
    "deberta-small": "microsoft/deberta-v3-small",
    "modernbert": "answerdotai/ModernBERT-base",
    "distilbert": "distilbert/distilbert-base-uncased",
}


# ── model ────────────────────────────────────────────────────────────────────

class ConfigGuardModel(nn.Module):
    """Encoder + mean pooling + two linear heads."""

    def __init__(self, backbone, n_categories=len(ATTACK_CATEGORIES), dropout=0.1):
        super().__init__()
        self.backbone = backbone
        hidden = backbone.config.hidden_size
        self.dropout = nn.Dropout(dropout)
        self.malicious_head = nn.Linear(hidden, 1)
        self.category_head = nn.Linear(hidden, n_categories)

    def forward(self, input_ids, attention_mask):
        out = self.backbone(input_ids=input_ids, attention_mask=attention_mask)
        states = out.last_hidden_state
        mask = attention_mask.unsqueeze(-1).to(states.dtype)
        pooled = (states * mask).sum(1) / mask.sum(1).clamp(min=1.0)
        pooled = self.dropout(pooled)
        return self.malicious_head(pooled).squeeze(-1), self.category_head(pooled)

    def heads_state_dict(self):
        return {k: v for k, v in self.state_dict().items() if not k.startswith("backbone.")}


class ProbabilityWrapper(nn.Module):
    """What the scanner runs: probabilities instead of logits (used for ONNX)."""

    def __init__(self, model):
        super().__init__()
        self.model = model

    def forward(self, input_ids, attention_mask):
        mal, cat = self.model(input_ids, attention_mask)
        return torch.sigmoid(mal), torch.softmax(cat, dim=-1)


# ── data ─────────────────────────────────────────────────────────────────────

def encode_split(df, context=True):
    texts = [model_text(r, context=context) for _, r in df.iterrows()]
    labels = df["label"].to_numpy(dtype=np.float32)
    cats = np.array([ATTACK_CATEGORIES.index(c) if c in ATTACK_CATEGORIES else -100
                     for c in df["category"]], dtype=np.int64)
    return texts, labels, cats


def batches(n, batch_size, shuffle, seed=0):
    order = list(range(n))
    if shuffle:
        random.Random(seed).shuffle(order)
    for i in range(0, n, batch_size):
        yield order[i:i + batch_size]


def tokenize(tokenizer, texts, max_len, device):
    enc = tokenizer(texts, truncation=True, max_length=max_len, padding=True, return_tensors="pt")
    return enc["input_ids"].to(device), enc["attention_mask"].to(device)


@torch.no_grad()
def predict(model, tokenizer, texts, max_len, device, batch_size=64, amp=False):
    model.eval()
    scores, cats = [], []
    for idx in batches(len(texts), batch_size, shuffle=False):
        ids, mask = tokenize(tokenizer, [texts[i] for i in idx], max_len, device)
        with torch.autocast("cuda", dtype=torch.float16, enabled=amp):
            mal, cat = model(ids, mask)
        scores.append(torch.sigmoid(mal.float()).cpu().numpy())
        cats.append(cat.float().argmax(-1).cpu().numpy())
    return np.concatenate(scores), np.concatenate(cats)


# ── smoke-test model (no download) ───────────────────────────────────────────

def tiny_model_and_tokenizer(texts):
    from tokenizers import Tokenizer, models, normalizers, pre_tokenizers, trainers
    from transformers import BertConfig, BertModel, PreTrainedTokenizerFast

    special = ["[PAD]", "[UNK]", "[CLS]", "[SEP]", "[MASK]"]
    tok = Tokenizer(models.WordPiece(unk_token="[UNK]"))
    tok.normalizer = normalizers.BertNormalizer(lowercase=True)
    tok.pre_tokenizer = pre_tokenizers.BertPreTokenizer()
    tok.train_from_iterator(texts, trainers.WordPieceTrainer(vocab_size=2000, special_tokens=special))
    tokenizer = PreTrainedTokenizerFast(tokenizer_object=tok, unk_token="[UNK]", pad_token="[PAD]",
                                        cls_token="[CLS]", sep_token="[SEP]", mask_token="[MASK]")
    config = BertConfig(vocab_size=tokenizer.vocab_size, hidden_size=64, num_hidden_layers=2,
                        num_attention_heads=2, intermediate_size=128, max_position_embeddings=512)
    return BertModel(config), tokenizer


# ── ONNX ─────────────────────────────────────────────────────────────────────

def export_onnx(model, tokenizer, out_dir, max_len, sample_texts):
    import onnxruntime as ort

    model = model.float().cpu().eval()
    wrapper = ProbabilityWrapper(model).eval()
    ids, mask = tokenize(tokenizer, sample_texts[:4], max_len, "cpu")
    path = os.path.join(out_dir, "model.onnx")
    kwargs = dict(input_names=["input_ids", "attention_mask"],
                  output_names=["p_malicious", "p_category"],
                  dynamic_axes={"input_ids": {0: "batch", 1: "seq"},
                                "attention_mask": {0: "batch", 1: "seq"},
                                "p_malicious": {0: "batch"}, "p_category": {0: "batch"}},
                  opset_version=17)
    try:
        torch.onnx.export(wrapper, (ids, mask), path, dynamo=False, **kwargs)
    except TypeError:  # older torch without the dynamo argument
        torch.onnx.export(wrapper, (ids, mask), path, **kwargs)

    with torch.no_grad():
        want_mal, want_cat = wrapper(ids, mask)
    sess = ort.InferenceSession(path, providers=["CPUExecutionProvider"])
    got_mal, got_cat = sess.run(None, {"input_ids": ids.numpy(), "attention_mask": mask.numpy()})
    diff = max(np.abs(got_mal - want_mal.numpy()).max(), np.abs(got_cat - want_cat.numpy()).max())
    print(f"ONNX export: {path} (max difference from PyTorch {diff:.2e})")
    if diff > 1e-3:
        raise SystemExit("ONNX output does not match PyTorch; not using this export.")
    return path


# ── loading a trained model ──────────────────────────────────────────────────

def load_trained(model_dir, device="cpu"):
    """Returns (model, tokenizer, meta) for a directory written by this script."""
    with open(os.path.join(model_dir, "meta.json"), encoding="utf-8") as f:
        meta = json.load(f)
    backbone_dir = os.path.join(model_dir, "backbone")
    tokenizer = AutoTokenizer.from_pretrained(backbone_dir)
    model = ConfigGuardModel(AutoModel.from_pretrained(backbone_dir), len(meta["categories"]))
    model.load_state_dict(torch.load(os.path.join(model_dir, "heads.pt"), map_location=device), strict=False)
    return model.to(device).eval(), tokenizer, meta


# ── training ─────────────────────────────────────────────────────────────────

def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    p.add_argument("--model", default="deberta", help=f"alias {list(MODEL_ALIASES)} or a Hugging Face id")
    p.add_argument("--name", help="output name (default: the alias or the id's last part)")
    p.add_argument("--data", default="./output/line_dataset.csv")
    p.add_argument("--epochs", type=int, default=3)
    p.add_argument("--lr", type=float, default=2e-5)
    p.add_argument("--batch-size", type=int, default=32)
    p.add_argument("--max-len", type=int, default=192)
    p.add_argument("--category-weight", type=float, default=0.5, help="weight of the category loss")
    p.add_argument("--no-context", action="store_true", help="read the line only, not the line before it")
    p.add_argument("--limit", type=int, help="use at most this many training rows (for quick tests)")
    p.add_argument("--onnx", action="store_true", help="also export models/<name>/model.onnx")
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--smoke", action="store_true", help="tiny random model on CPU, no download")
    args = p.parse_args(argv)

    random.seed(args.seed)
    np.random.seed(args.seed)
    torch.manual_seed(args.seed)
    device = "cuda" if torch.cuda.is_available() and not args.smoke else "cpu"
    amp = device == "cuda"

    splits = load_splits(args.data)
    if args.smoke:
        args.limit = args.limit or 1500
        args.epochs, args.lr, args.batch_size, args.max_len = 1, 1e-3, 32, 96
        splits = {"train": splits["train"].sample(args.limit, random_state=0).reset_index(drop=True),
                  "val": splits["val"].sample(400, random_state=0).reset_index(drop=True),
                  "test": splits["test"].sample(600, random_state=0).reset_index(drop=True)}
    elif args.limit:
        splits["train"] = splits["train"].sample(min(args.limit, len(splits["train"])),
                                                 random_state=args.seed).reset_index(drop=True)

    context = not args.no_context
    data = {s: encode_split(df, context) for s, df in splits.items()}
    train_texts, train_y, train_cat = data["train"]

    if args.smoke:
        backbone, tokenizer = tiny_model_and_tokenizer(train_texts)
        name, model_id = args.name or "smoke", "tiny-random-bert"
    else:
        model_id = MODEL_ALIASES.get(args.model, args.model)
        name = args.name or (args.model if args.model in MODEL_ALIASES else model_id.split("/")[-1])
        tokenizer = AutoTokenizer.from_pretrained(model_id)
        backbone = AutoModel.from_pretrained(model_id)
    model = ConfigGuardModel(backbone).to(device)
    print(f"Model {model_id} on {device}; train {len(train_texts)}, val {len(data['val'][0])}, "
          f"test {len(data['test'][0])}")

    n_pos = float(train_y.sum())
    pos_weight = torch.tensor((len(train_y) - n_pos) / max(n_pos, 1.0), device=device)
    bce = nn.BCEWithLogitsLoss(pos_weight=pos_weight)
    ce = nn.CrossEntropyLoss(ignore_index=-100)

    no_decay = ("bias", "LayerNorm.weight", "layer_norm.weight", "norm.weight")
    params = [
        {"params": [p for n, p in model.named_parameters() if not any(k in n for k in no_decay)],
         "weight_decay": 0.01},
        {"params": [p for n, p in model.named_parameters() if any(k in n for k in no_decay)],
         "weight_decay": 0.0},
    ]
    optimizer = torch.optim.AdamW(params, lr=args.lr)
    steps = args.epochs * math.ceil(len(train_texts) / args.batch_size)
    warmup = max(1, int(0.06 * steps))
    scheduler = torch.optim.lr_scheduler.LambdaLR(
        optimizer, lambda s: min((s + 1) / warmup, max(0.0, (steps - s) / max(1, steps - warmup))))
    scaler = torch.amp.GradScaler("cuda", enabled=amp)

    from sklearn.metrics import average_precision_score
    best_ap, best_state, start = -1.0, None, time.time()
    for epoch in range(1, args.epochs + 1):
        model.train()
        total, seen = 0.0, 0
        for step, idx in enumerate(batches(len(train_texts), args.batch_size, True, args.seed + epoch), 1):
            ids, mask = tokenize(tokenizer, [train_texts[i] for i in idx], args.max_len, device)
            y = torch.tensor(train_y[idx], device=device)
            cat = torch.tensor(train_cat[idx], device=device)
            with torch.autocast("cuda", dtype=torch.float16, enabled=amp):
                mal_logit, cat_logits = model(ids, mask)
            loss = bce(mal_logit.float(), y)
            if (cat != -100).any():
                loss = loss + args.category_weight * ce(cat_logits.float(), cat)
            optimizer.zero_grad(set_to_none=True)
            scaler.scale(loss).backward()
            scaler.unscale_(optimizer)
            nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            scaler.step(optimizer)
            scaler.update()
            scheduler.step()
            total += loss.item() * len(idx)
            seen += len(idx)
            if step % 200 == 0:
                print(f"  epoch {epoch} step {step}: loss {total / seen:.4f}")

        val_scores, _ = predict(model, tokenizer, data["val"][0], args.max_len, device, amp=amp)
        ap = average_precision_score(data["val"][1], val_scores)
        print(f"epoch {epoch}: train loss {total / seen:.4f}, val PR-AUC {ap:.4f} "
              f"({time.time() - start:.0f}s)")
        if ap > best_ap:
            best_ap = ap
            best_state = {k: v.detach().cpu().clone() for k, v in model.state_dict().items()}

    model.load_state_dict(best_state)
    val_scores, _ = predict(model, tokenizer, data["val"][0], args.max_len, device, amp=amp)
    threshold = choose_threshold(data["val"][1], val_scores)
    test_scores, test_cat_idx = predict(model, tokenizer, data["test"][0], args.max_len, device, amp=amp)
    test_cats = np.where(test_scores >= threshold, np.array(ATTACK_CATEGORIES)[test_cat_idx], "none")

    r = report(splits["test"], test_scores, threshold, test_cats, name=name)
    r.update(model_id=model_id, epochs=args.epochs, lr=args.lr, max_len=args.max_len,
             context=context, train_rows=len(train_texts), val_pr_auc=round(float(best_ap), 4),
             train_seconds=round(time.time() - start, 1), device=device)
    print_report(r)
    save_report(r, f"./results/{name}.json")

    out_dir = os.path.join("models", name)
    os.makedirs(os.path.join(out_dir, "backbone"), exist_ok=True)
    model.backbone.save_pretrained(os.path.join(out_dir, "backbone"))
    tokenizer.save_pretrained(os.path.join(out_dir, "backbone"))
    torch.save(model.heads_state_dict(), os.path.join(out_dir, "heads.pt"))
    meta = {"model_id": model_id, "categories": ATTACK_CATEGORIES, "threshold": threshold,
            "max_len": args.max_len, "context": context}
    with open(os.path.join(out_dir, "meta.json"), "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2)
    print(f"Saved model to {out_dir}/")

    if args.onnx:
        export_onnx(model, tokenizer, out_dir, args.max_len, data["test"][0])


if __name__ == "__main__":
    main()
