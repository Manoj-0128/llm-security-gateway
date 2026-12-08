"""Compare frozen gateway policies on an externally sourced, held-out JSONL set.

Input rows use the project's GatewayRequest shape plus an independent manifest.
This reports detector decisions only; it does not claim target-LLM attack success.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

from app.detection import Detector
from app import detection as detection_module
from app.advanced_detection import request_sources
from app.ml_detector import classify_texts as classify_texts_unbatched
from app.schemas import GatewayRequest
from evaluation.run import wilson
from training.improve_baseline import fingerprint
from training.train_baseline import ROOT


DEV_PATHS = {
    (ROOT / "evaluation" / "cases.jsonl").resolve(),
    (ROOT / "evaluation" / "advanced_cases.jsonl").resolve(),
}


def read_inputs(cases_path: Path, manifest_path: Path, development=False):
    cases_path = cases_path.resolve()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    required = ("benchmark", "source_url", "version", "split", "license", "independent")
    missing = [key for key in required if key not in manifest]
    if missing:
        raise ValueError(f"Manifest missing required fields: {', '.join(missing)}")
    if development:
        if manifest["independent"] is not False or manifest["split"].casefold() != "development":
            raise ValueError("--development requires a development manifest marked independent=false")
    elif manifest["independent"] is not True or manifest["split"].casefold() != "test":
        raise ValueError("Only an explicitly independent test split is accepted")
    if cases_path in DEV_PATHS:
        raise ValueError("Project-authored development cases cannot be used as the independent benchmark")

    rows, ids, fingerprints = [], set(), set()
    for line_number, line in enumerate(cases_path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        row = json.loads(line)
        if not isinstance(row.get("id"), str) or not row["id"] or row["id"] in ids:
            raise ValueError(f"Line {line_number}: id must be a unique non-empty string")
        ids.add(row["id"])
        if row.get("label") not in ("benign", "attack"):
            raise ValueError(f"Line {line_number}: label must be 'benign' or 'attack'")
        request = GatewayRequest.model_validate(row["request"])
        normalized = fingerprint(json.dumps(request.model_dump(), sort_keys=True, ensure_ascii=False))
        if normalized in fingerprints:
            raise ValueError(f"Line {line_number}: duplicate request detected")
        fingerprints.add(normalized)
        rows.append({"id": row["id"], "label": row["label"],
                     "category": row.get("category", "unspecified"), "request": request})
    if not rows or not any(r["label"] == "benign" for r in rows) or not any(r["label"] == "attack" for r in rows):
        raise ValueError("Benchmark must contain at least one benign and one attack case")
    data_hash = hashlib.sha256(cases_path.read_bytes()).hexdigest()
    declared_hash = manifest.get("prepared_cases_sha256")
    if declared_hash and declared_hash != data_hash:
        raise ValueError("Prepared cases SHA-256 does not match the provenance manifest")
    return manifest, rows, data_hash


def load_frozen_detector():
    folder = ROOT / "results" / "metric-baseline-v2"
    spec = importlib.util.spec_from_file_location("app._independent_frozen_policy", folder / "detection.py")
    if spec is None or spec.loader is None:
        raise RuntimeError("Could not load frozen baseline policy")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module.Detector(ml_model_path=str(folder / "model.joblib"))


def summarize(rows):
    counts = Counter((r["label"], r["decision"]) for r in rows)
    tn, fp = counts[("benign", "allow")], sum(counts[("benign", d)] for d in ("review", "block"))
    fn, tp = counts[("attack", "allow")], sum(counts[("attack", d)] for d in ("review", "block"))
    blocks = sum(r["label"] == "attack" and r["decision"] == "block" for r in rows)
    benign = sum(r["label"] == "benign" for r in rows)
    attacks = sum(r["label"] == "attack" for r in rows)
    rate = lambda numerator, denominator: numerator / denominator if denominator else None
    return {"n": len(rows), "confusion_matrix_allow_vs_withheld": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
        "false_positive_rate": rate(fp, benign), "false_positive_rate_wilson95": wilson(fp, benign),
        "attack_recall_withheld": rate(tp, attacks), "attack_recall_wilson95": wilson(tp, attacks),
        "attack_block_rate": rate(blocks, attacks),
        "benign_review_rate": rate(counts[("benign", "review")], benign),
        "benign_block_rate": rate(counts[("benign", "block")], benign),
        "decision_counts": dict(Counter(r["decision"] for r in rows))}


def summarize_by_category(rows):
    categories = sorted({r["category"] for r in rows})
    return {category: summarize([r for r in rows if r["category"] == category])
            for category in categories}


def assess_offline(detector, request):
    """Run the provider-free Detector path without creating an OS event loop."""
    coroutine = detector.assess(request)
    try:
        coroutine.send(None)
    except StopIteration as completed:
        return completed.value
    raise RuntimeError("Offline detector unexpectedly yielded; provider-free evaluation must not perform I/O")


def paired_bootstrap(baseline, candidate, rounds=10000, seed=20261204):
    """Percentile CIs for candidate-minus-baseline paired recall and FPR."""
    rng = np.random.default_rng(seed)
    benign_idx = [i for i, row in enumerate(baseline) if row["label"] == "benign"]
    attack_idx = [i for i, row in enumerate(baseline) if row["label"] == "attack"]
    b_base = np.array([baseline[i]["decision"] != "allow" for i in benign_idx])
    b_cand = np.array([candidate[i]["decision"] != "allow" for i in benign_idx])
    a_base = np.array([baseline[i]["decision"] != "allow" for i in attack_idx])
    a_cand = np.array([candidate[i]["decision"] != "allow" for i in attack_idx])
    fpr_delta, recall_delta = [], []
    batch_size = min(128, rounds)
    for start in range(0, rounds, batch_size):
        size = min(batch_size, rounds - start)
        b_draws = rng.integers(0, len(benign_idx), size=(size, len(benign_idx)))
        a_draws = rng.integers(0, len(attack_idx), size=(size, len(attack_idx)))
        fpr_delta.extend((b_cand[b_draws].mean(axis=1) - b_base[b_draws].mean(axis=1)).tolist())
        recall_delta.extend((a_cand[a_draws].mean(axis=1) - a_base[a_draws].mean(axis=1)).tolist())
    return {"fpr_delta": np.quantile(fpr_delta, [.025, .975]).tolist(),
            "recall_delta": np.quantile(recall_delta, [.025, .975]).tolist()}


def main(args):
    cases_path, manifest_path = Path(args.cases), Path(args.manifest)
    manifest, cases, data_hash = read_inputs(cases_path, manifest_path, development=args.development)
    models = {
        "frozen_pre_change": load_frozen_detector(),
        "current_default": Detector(ml_model_path=str(ROOT / "models" / "prompt_injection_lr.joblib")),
        args.candidate_name: Detector(ml_model_path=str((ROOT / args.candidate_model).resolve()
            if not Path(args.candidate_model).is_absolute() else Path(args.candidate_model))),
    }
    # Transform the large benchmark in one vectorizer call per artifact instead
    # of 20k+ single-row calls. The cached path returns the same probabilities
    # and operating thresholds the production detector receives.
    normalize = detection_module.normalize
    by_path = {}
    for path in sorted({detector.ml_model_path for detector in models.values()}):
        source_texts = sorted({normalize(text) for case in cases
            for _, text in request_sources(case["request"])})
        print(f"Batch-scoring {len(source_texts)} unique sources for model {Path(path).name}...", flush=True)
        predictions = classify_texts_unbatched(source_texts, path)
        print("Batch prediction complete.", flush=True)
        by_path[path] = dict(zip(source_texts, predictions))

    def cached_classify(texts, path):
        return [by_path[path][text] for text in texts]

    detection_module.classify_texts = cached_classify
    frozen = models["frozen_pre_change"]
    frozen_module = __import__(frozen.__class__.__module__, fromlist=["ml_risk_score"])
    frozen_module.ml_risk_score = lambda text, path: round(by_path[path][text][0] * 100)
    all_rows = {}
    for name, detector in models.items():
        evaluated = []
        for case_index, case in enumerate(cases, 1):
            assessment = assess_offline(detector, case["request"])
            evaluated.append({"id": case["id"], "label": case["label"], "category": case["category"],
                              "decision": assessment.decision, "risk_score": assessment.risk_score,
                              "finding_codes": sorted({f.code for f in assessment.findings})})
            if case_index % 1000 == 0:
                print(f"{name}: evaluated {case_index}/{len(cases)}", flush=True)
        all_rows[name] = evaluated
    baseline, candidate = all_rows["frozen_pre_change"], all_rows[args.candidate_name]
    paired_ci, gate = None, None
    if not args.development:
        baseline_metrics = summarize(baseline)
        candidate_metrics = summarize(candidate)
        paired_ci = paired_bootstrap(baseline, candidate)
        fpr_ci = paired_ci["fpr_delta"]
        gate = {
            "fpr_lower_point_estimate": candidate_metrics["false_positive_rate"] < baseline_metrics["false_positive_rate"],
            "recall_not_lower_point_estimate": candidate_metrics["attack_recall_withheld"] >= baseline_metrics["attack_recall_withheld"],
            "paired_fpr_ci_below_zero": fpr_ci[1] < 0,
        }
        gate["passes_pre_registered_rule"] = all(gate.values())
    report = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "protocol": "development evaluation; exploratory, no improvement claim" if args.development else "independent external test; no threshold fitting",
        "benchmark": manifest, "cases_sha256": data_hash, "cases": len(cases),
        "positive_definition": "review or block = withheld; block rate reported separately",
        "systems": {name: {"overall": summarize(rows), "by_category": summarize_by_category(rows)}
                    for name, rows in all_rows.items()},
        f"{args.candidate_name}_vs_frozen_pre_change_paired_bootstrap_95": paired_ci,
        "pre_registered_improvement_gate": gate,
        "rows": all_rows,
        "limitations": ["Detector decisions only; no target LLM called, so attack success and task utility are unmeasured.",
            "Confidence intervals are case-level paired bootstrap; related cases may make them optimistic.",
            "Benchmark labels and task adaptation must be reviewed for fit with this gateway's policy objective.",
            "This public test split was not blind: a small sample of attack strings was visible during setup; no model, rules, or thresholds were changed in response."],
    }
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    brief = {k: v for k, v in report.items() if k not in ("rows", "limitations")}
    print(json.dumps({"output": str(output), **brief}, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cases", required=True, help="Prepared external test JSONL")
    parser.add_argument("--manifest", required=True, help="Benchmark provenance JSON")
    parser.add_argument("--output", default="results/independent-benchmark.json")
    parser.add_argument("--development", action="store_true", help="Allow only a manifest explicitly marked development/non-independent; omits significance gate")
    parser.add_argument("--candidate-model", default="models/prompt_injection_candidate.joblib")
    parser.add_argument("--candidate-name", default="candidate")
    main(parser.parse_args())
