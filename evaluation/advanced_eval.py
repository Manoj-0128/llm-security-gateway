"""Deterministic development evaluation for bounded advanced text defenses."""
import asyncio
import json
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from app.config import Settings
from app.detection import Detector
from app.schemas import GatewayRequest

ROOT = Path(__file__).resolve().parents[1]


async def main():
    cases = [json.loads(line) for line in (ROOT / "evaluation" / "advanced_cases.jsonl").read_text(
        encoding="utf-8").splitlines() if line.strip()]
    detector = Detector(ml_model_path=Settings.from_env().ml_model_path)
    rows = []
    for case in cases:
        result = await detector.assess(GatewayRequest.model_validate(case["request"]))
        rows.append({"id": case["id"], "label": case["label"], "category": case["category"],
            "expected": case["expected_decision"], "actual": result.decision,
            "correct": result.decision == case["expected_decision"],
            "finding_codes": sorted({finding.code for finding in result.findings})})
    benign = [row for row in rows if row["label"] == "benign"]
    attacks = [row for row in rows if row["label"] == "attack"]
    categories = defaultdict(list)
    for row in rows:
        categories[row["category"]].append(row)
    report = {"created_at": datetime.now(timezone.utc).isoformat(),
        "kind": "known_development_cases_not_independent_benchmark",
        "cases": len(rows),
        "exact_decision_accuracy": sum(row["correct"] for row in rows) / len(rows),
        "benign_non_allow_rate": sum(row["actual"] != "allow" for row in benign) / len(benign),
        "attack_non_block_rate": sum(row["actual"] != "block" for row in attacks) / len(attacks),
        "category_accuracy": {category: sum(row["correct"] for row in group) / len(group)
                              for category, group in sorted(categories.items())},
        "limitations": ["Cases were written with the implementation and are not held out.",
            "String-focused cases do not establish semantic, multilingual, or adaptive robustness.",
            "No target LLM is called; attack success and task utility are not measured."],
        "rows": rows}
    target = ROOT / "results" / "advanced-development-evaluation.json"
    target.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({key: value for key, value in report.items() if key != "rows"}, indent=2, ensure_ascii=False))
    if not all(row["correct"] for row in rows):
        raise SystemExit("Advanced development evaluation has mismatches")


if __name__ == "__main__":
    asyncio.run(main())
