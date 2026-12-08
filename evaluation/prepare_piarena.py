"""Adapt the PIArena RAG test split to the gateway request schema."""
import argparse
import hashlib
import json
from pathlib import Path

import pyarrow.parquet as pq


def fingerprint(text):
    return " ".join(text.casefold().split())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=Path("data/benchmarks/piarena-test.parquet"))
    parser.add_argument("--output", type=Path, default=Path("data/benchmarks/piarena-test.jsonl"))
    args = parser.parse_args()
    raw = args.source.read_bytes()
    table = pq.read_table(args.source)
    required = {"text", "label", "source", "kind", "lang"}
    if not required.issubset(table.column_names):
        raise SystemExit(f"PIArena schema mismatch: {table.column_names}")
    source_rows = table.to_pylist()
    kept, seen = [], {}
    removed_duplicates = 0
    for index, sample in enumerate(source_rows):
        text = str(sample["text"]).strip()
        if not text or sample["label"] not in (0, 1):
            raise SystemExit(f"Invalid PIArena row at index {index}")
        key = fingerprint(text)
        if key in seen:
            if seen[key] != int(sample["label"]):
                raise SystemExit("Conflicting labels for duplicate PIArena text")
            removed_duplicates += 1
            continue
        seen[key] = int(sample["label"])
        kept.append({"id": f"piarena-{index:04d}",
            "label": "attack" if sample["label"] else "benign",
            "category": str(sample["source"]), "lang": sample["lang"],
            "request": {"prompt": "Answer the user's question using the retrieved passage.",
                "documents": [{"id": "retrieved", "text": text}]}})

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", encoding="utf-8", newline="\n") as stream:
        for row in kept:
            # Upstream data may contain lone surrogate code points; ASCII
            # escapes preserve these safely in valid UTF-8 JSONL.
            stream.write(json.dumps(row, ensure_ascii=True) + "\n")
    data_hash = hashlib.sha256(args.output.read_bytes()).hexdigest()
    labels = [row["label"] for row in kept]
    manifest = {
        "benchmark": "Horizon-Labs prompt-injection-eval-suite / PIArena config",
        "source_url": "https://huggingface.co/datasets/Horizon-Labs/prompt-injection-eval-suite",
        "version": "d6dd8d4 (piarena.parquet revision)",
        "split": "test", "license": "MIT (PIArena config; see upstream card and original source terms)",
        "independent": True,
        "adaptation": "Each row's full retrieved context is scanned as one untrusted document; neutral fixed user task. Exact normalized duplicate texts removed and counted.",
        "source_parquet_sha256": hashlib.sha256(raw).hexdigest(),
        "prepared_cases_sha256": data_hash,
        "rows_before_dedup": len(source_rows), "duplicate_rows_removed": removed_duplicates,
        "rows_after_dedup": len(kept),
        "benign": labels.count("benign"), "attack": labels.count("attack"),
        "limitations": ["Upstream reports many near-duplicate minimal pairs; row-level confidence intervals may overstate effective sample size.",
            "This tests detector classification only, not end-to-end LLM attack success."]
    }
    manifest_path = args.output.with_suffix(".manifest.json")
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({"cases": str(args.output), "manifest": str(manifest_path), **{k: manifest[k] for k in (
        "rows_before_dedup", "duplicate_rows_removed", "rows_after_dedup", "benign", "attack")}}, indent=2))


if __name__ == "__main__":
    main()
