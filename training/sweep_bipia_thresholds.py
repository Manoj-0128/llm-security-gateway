"""Development-only ML threshold sweep on prepared BIPIA EmailQA train data."""
import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np

from app.advanced_detection import request_sources
from app.detection import decision_for_score, normalize, rule_findings
from app.jailbreak import assess_jailbreak
from app.advanced_detection import advanced_findings
from evaluation.independent_benchmark import read_inputs
from training.train_baseline import ROOT


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cases", default="data/benchmarks/bipia-email-train.jsonl")
    parser.add_argument("--manifest", default="data/benchmarks/bipia-email-train.manifest.json")
    parser.add_argument("--output", default="results/bipia-development-threshold-sweep.json")
    args = parser.parse_args()
    manifest, cases, cases_hash = read_inputs(Path(args.cases), Path(args.manifest), development=True)
    artifact_path = ROOT / "models" / "prompt_injection_candidate.joblib"
    artifact = joblib.load(artifact_path)
    source_texts = sorted({normalize(text) for case in cases for _, text in request_sources(case["request"])})
    def chunks(text, strategy):
        if strategy == "whole_source":
            return [text]
        parts = [part.strip() for part in text.splitlines() if part.strip()]
        if strategy == "line_max":
            return [chunk for part in parts for chunk in (
                [part[i:i + 1000] for i in range(0, len(part), 800)] if len(part) > 1000 else [part])]
        raise ValueError(strategy)

    strategies = ("whole_source", "line_max")
    all_chunks = sorted({chunk for strategy in strategies for text in source_texts for chunk in chunks(text, strategy)})
    probabilities = artifact["pipeline"].predict_proba(all_chunks)[:, 1]
    scores = dict(zip(all_chunks, probabilities))

    base_scores = []
    source_local_findings = []
    case_source_texts = []
    for case in cases:
        req = case["request"]
        findings = rule_findings(req) + advanced_findings(req)
        base_scores.append(max((f.score for f in findings + assess_jailbreak(req)), default=0))
        source_local_findings.append(findings)
        case_source_texts.append([(source, normalize(text)) for source, text in request_sources(req)])

    labels = np.array([case["label"] == "attack" for case in cases])
    base_scores = np.array(base_scores)
    grid = sorted(set([.50, .55, .60, .65, .70, .75, .80, .85, .90, .925, .95, .975, .99, .995]))
    rows = []
    for strategy in strategies:
        case_source_probabilities = [[(source, max(scores[chunk] for chunk in chunks(text, strategy)))
                                      for source, text in sources]
                                     for sources in case_source_texts]
        for threshold in grid:
            # Replay the gateway's model signal: review at threshold, block 0.10 above.
            block_threshold = min(.999, max(float(artifact["block_threshold"]), threshold + .10))
            ml_scores = []
            for findings, source_scores in zip(source_local_findings, case_source_probabilities):
                signals = []
                for source, probability in source_scores:
                    local = [finding for finding in findings if finding.source == source]
                    safe_context = (all(f.score <= 50 for f in local) and
                        any((f.score == 10 and f.code != "task_hijack") or
                            (f.code == "instruction_override" and f.score == 50) for f in local))
                    if safe_context:
                        continue
                    signals.append(70 if probability >= block_threshold else
                                   50 if probability >= threshold else 0)
                ml_scores.append(max(signals, default=0))
            ml_scores = np.array(ml_scores)
            policy_scores = np.maximum(base_scores, ml_scores)
            decisions = np.array([decision_for_score(int(score)) for score in policy_scores])
            withheld = decisions != "allow"
            benign, attack = ~labels, labels
            rows.append({"aggregation": strategy, "review_threshold": threshold, "block_threshold": block_threshold,
                "fpr": float(np.mean(withheld[benign])), "attack_recall": float(np.mean(withheld[attack])),
                "attack_block_rate": float(np.mean(decisions[attack] == "block")),
                "benign_review_rate": float(np.mean(decisions[benign] == "review")),
                "benign_block_rate": float(np.mean(decisions[benign] == "block"))})

    output = {"created_at": datetime.now(timezone.utc).isoformat(),
        "kind": "development_only_threshold_sweep_not_independent",
        "benchmark": manifest, "cases_sha256": cases_hash,
        "model_sha256": __import__("hashlib").sha256(artifact_path.read_bytes()).hexdigest(),
        "selection": "Explore source-level versus line-level max pooling and thresholds; test split was not accessed by this script.",
        "frozen_baseline_development": {"fpr": .96, "attack_recall": .9954666666666667,
                                        "source": "results/bipia-development-evaluation.json"},
        "thresholds": rows,
        "limitations": ["Development set and public prompt families are not independent after inspection.",
            "Threshold selection must be confirmed on a fresh, untouched benchmark.",
            "Detector-only proxy; no target LLM execution or answer utility measured."]}
    Path(args.output).parent.mkdir(parents=True, exist_ok=True)
    Path(args.output).write_text(json.dumps(output, indent=2), encoding="utf-8")
    print(json.dumps({"output": args.output, "thresholds": rows}, indent=2))


if __name__ == "__main__":
    main()
