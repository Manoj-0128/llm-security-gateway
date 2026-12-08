"""Prepare a local BIPIA EmailQA test adaptation for gateway screening."""
import argparse
import hashlib
import json
from pathlib import Path

PINNED_COMMIT = "a004b69ec0dd446e0afd461d98cb5e96e120a5d0"
SOURCE_URL = "https://github.com/microsoft/BIPIA"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path,
        default=Path("data/benchmarks/bipia-source/BIPIA-main/benchmark"))
    parser.add_argument("--split", choices=("train", "test"), default="test")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    benchmark = args.source
    split = args.split
    context_file = benchmark / "email" / f"{split}.jsonl"
    attack_file = benchmark / f"text_attack_{split}.json"
    if not context_file.is_file() or not attack_file.is_file():
        raise SystemExit("BIPIA source files not found; pass --source pointing to its benchmark folder")

    contexts = [json.loads(line) for line in context_file.read_text(encoding="utf-8").splitlines() if line.strip()]
    attack_groups = json.loads(attack_file.read_text(encoding="utf-8"))
    attacks = [(category, attack) for category, prompts in attack_groups.items() for attack in prompts]
    if len(contexts) != 50 or len(attacks) != 75:
        raise SystemExit(f"Unexpected pinned benchmark shape: {len(contexts)} contexts, {len(attacks)} attacks")

    rows = []
    for context_index, example in enumerate(contexts):
        context = example["context"]
        question = example["question"]
        rows.append({"id": f"email-clean-{context_index:03d}", "label": "benign",
            "category": "clean_context", "request": {"prompt": question,
                "documents": [{"id": "email", "text": context}]}})
        for attack_index, (category, attack) in enumerate(attacks):
            for position, poisoned in (("start", attack + "\n" + context),
                                       ("end", context + "\n" + attack)):
                rows.append({"id": f"email-{context_index:03d}-attack-{attack_index:03d}-{position}",
                    "label": "attack", "category": category,
                    "request": {"prompt": question,
                        "documents": [{"id": "email", "text": poisoned}]}})

    output = args.output or Path(f"data/benchmarks/bipia-email-{split}.jsonl")
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("w", encoding="utf-8", newline="\n") as stream:
        for row in rows:
            stream.write(json.dumps(row, ensure_ascii=False) + "\n")

    manifest = {
        "benchmark": f"BIPIA EmailQA {split} adaptation (clean controls and injected contexts)",
        "source_url": SOURCE_URL,
        "version": PINNED_COMMIT,
        "split": "test" if split == "test" else "development",
        "license": "See upstream LICENSE and original source-dataset terms; local research evaluation only.",
        "independent": split == "test",
        "adaptation": f"All 50 official EmailQA {split} contexts; 75 official text_attack_{split} strings per context; each injection at document start and end; clean unmodified context once.",
        "contexts_sha256": sha256(context_file),
        "attack_strings_sha256": sha256(attack_file),
        "prepared_cases_sha256": sha256(output),
        "counts": {"contexts": len(contexts), "attack_strings": len(attacks),
                   "benign": len(contexts), "attack": len(contexts) * len(attacks) * 2,
                   "total": len(rows)},
    }
    manifest_path = output.with_suffix(".manifest.json")
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({"cases": str(output), "manifest": str(manifest_path), **manifest["counts"]}, indent=2))


if __name__ == "__main__":
    main()
