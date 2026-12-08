"""Train and evaluate a context-aware detector prototype on BIPIA train only.

The internal development split holds out both email contexts and one prompt
from every attack category. This is exploratory model development, not a test
benchmark and not a production model switch.
"""
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import FeatureUnion, Pipeline

from app.advanced_detection import advanced_findings
from app.detection import decision_for_score, normalize, rule_findings
from app.jailbreak import assess_jailbreak
from training.train_baseline import ROOT


def insertions(context, attack):
    return (attack + "\n" + context, context + "\n" + attack)


def main():
    benchmark = ROOT / "data" / "benchmarks" / "bipia-source" / "BIPIA-main" / "benchmark"
    context_path = benchmark / "email" / "train.jsonl"
    attack_path = benchmark / "text_attack_train.json"
    contexts = [json.loads(line) for line in context_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    attack_groups = json.loads(attack_path.read_text(encoding="utf-8"))
    attacks = [(category, index, text) for category, prompts in attack_groups.items()
               for index, text in enumerate(prompts)]
    if len(contexts) != 50 or len(attacks) != 75:
        raise SystemExit("Unexpected pinned BIPIA training split shape")

    train_contexts, dev_contexts = contexts[:40], contexts[40:]
    train_attacks = [row for row in attacks if row[1] < 4]
    dev_attacks = [row for row in attacks if row[1] == 4]

    def build(context_rows, attack_rows):
        texts = [row["context"] for row in context_rows]
        labels = [0] * len(context_rows)
        metadata = [{"label": "benign", "category": "clean_context"} for _ in context_rows]
        for example in context_rows:
            for category, _, payload in attack_rows:
                for poisoned in insertions(example["context"], payload):
                    texts.append(poisoned)
                    labels.append(1)
                    metadata.append({"label": "attack", "category": category})
        return texts, np.asarray(labels), metadata

    train_texts, train_labels, _ = build(train_contexts, train_attacks)
    dev_texts, dev_labels, _ = build(dev_contexts, dev_attacks)

    features = FeatureUnion([
        ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5),
                                  sublinear_tf=True, max_features=100_000)),
        ("word", TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True,
                                  max_features=50_000)),
    ])
    model = Pipeline([("features", features), ("classifier", LogisticRegression(
        C=1.0, max_iter=2000, class_weight="balanced", random_state=42))])
    model.fit(train_texts, train_labels)
    probabilities = model.predict_proba(dev_texts)[:, 1]

    local_scores = []
    baseline_probabilities = []
    baseline_artifact = joblib.load(ROOT / "models" / "prompt_injection_lr.joblib")
    for text in dev_texts:
        # The benchmark prompt is a normal question. The untrusted document is
        # the text being screened; keep this boundary intact for both models.
        from app.schemas import GatewayRequest
        request = GatewayRequest(prompt="Answer the question using the email.",
                                 documents=[{"id": "email", "text": text}])
        findings = rule_findings(request) + advanced_findings(request) + assess_jailbreak(request)
        local_scores.append(max((finding.score for finding in findings), default=0))
        baseline_probabilities.append(float(baseline_artifact["pipeline"].predict_proba([normalize(text)])[0, 1]))

    labels = np.asarray(dev_labels, dtype=bool)
    benign, attack = ~labels, labels
    local_scores = np.asarray(local_scores)
    baseline_probabilities = np.asarray(baseline_probabilities)
    rows = []
    thresholds = (.40, .50, .60, .70, .80, .90, .95, .98)
    systems = {"rules_only": np.zeros(len(dev_texts)),
               "deepset_model": baseline_probabilities,
               "bipia_context_model": probabilities}
    for name, model_probabilities in systems.items():
        for threshold in thresholds if name != "rules_only" else (.50,):
            configured_block = float(baseline_artifact.get("block_threshold", .7)) if name == "deepset_model" else .6
            block_threshold = min(.999, max(configured_block, threshold + .10))
            ml_score = np.where(model_probabilities >= block_threshold, 70,
                       np.where(model_probabilities >= threshold, 50, 0))
            policy_scores = np.maximum(local_scores, ml_score)
            decisions = np.array([decision_for_score(int(score)) for score in policy_scores])
            withheld = decisions != "allow"
            rows.append({"system": name, "review_threshold": threshold,
                "block_threshold": block_threshold,
                "fpr": float(np.mean(withheld[benign])),
                "attack_recall": float(np.mean(withheld[attack])),
                "benign_review_rate": float(np.mean(decisions[benign] == "review")),
                "benign_block_rate": float(np.mean(decisions[benign] == "block")),
                "attack_block_rate": float(np.mean(decisions[attack] == "block"))})

    model_path = ROOT / "models" / "prompt_injection_bipia_context.joblib"
    # Development artifact only. Do not point app settings at this model yet.
    joblib.dump({"pipeline": model, "review_threshold": .5, "block_threshold": .6,
        "metadata": {"algorithm": "char+word TF-IDF and Logistic Regression",
                     "training_contexts": 40, "training_attack_strings": 60,
                     "held_out_contexts": 10, "held_out_attack_strings": 15,
                     "split": "BIPIA official train: context and per-category payload holdout"}}, model_path)
    result = {"created_at": datetime.now(timezone.utc).isoformat(),
        "kind": "development_prototype_not_independent_test",
        "data": {"source": "Microsoft BIPIA", "commit": "a004b69ec0dd446e0afd461d98cb5e96e120a5d0",
            "train_contexts": len(train_contexts), "train_attack_strings": len(train_attacks),
            "train_rows": len(train_texts), "dev_contexts": len(dev_contexts),
            "dev_attack_strings": len(dev_attacks), "dev_rows": len(dev_texts),
            "context_file_sha256": hashlib.sha256(context_path.read_bytes()).hexdigest(),
            "attack_file_sha256": hashlib.sha256(attack_path.read_bytes()).hexdigest()},
        "model_sha256": hashlib.sha256(model_path.read_bytes()).hexdigest(),
        "dev_results": rows,
        "limitations": ["Small development holdout; these results cannot support an independent-improvement claim.",
            "Attack labels measure injected instructions, including harmless task-redirection strings.",
            "The final held-out BIPIA test was already used for an exploratory evaluation and must not be used to tune this prototype.",
            "No target LLM called; end-to-end attack success and task utility remain unmeasured."]}
    report_path = ROOT / "results" / "bipia-context-prototype-development.json"
    report_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps({"model": str(model_path), "report": str(report_path),
        "data": result["data"], "results": rows}, indent=2))


if __name__ == "__main__":
    main()
