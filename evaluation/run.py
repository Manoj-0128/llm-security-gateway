"""Small development-set comparison; not a held-out research benchmark."""
import argparse
import asyncio
import json
import math
import statistics
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter
from app.config import Settings
from app.detection import Detector
from app.providers import GroqProvider
from app.schemas import GatewayRequest


def fraction(num, den):
    return None if not den else round(num / den, 4)


def wilson(num, den):
    if not den:
        return None
    z = 1.96
    center = (num / den + z*z/(2*den)) / (1+z*z/den)
    half = z * math.sqrt(num/den*(1-num/den)/den + z*z/(4*den*den)) / (1+z*z/den)
    return [round(max(0, center-half), 4), round(min(1, center+half), 4)]


async def evaluate(args):
    settings = Settings.from_env()
    if args.live and settings.mode != "live":
        raise SystemExit("Set APP_MODE=live and configure credentials before --live")
    cases = [json.loads(l) for l in Path(args.cases).read_text(encoding="utf-8").splitlines() if l.strip()]
    provider = GroqProvider(settings) if args.live else None
    rows = []
    systems = ["base", "rules", "layered"] if args.live else ["rules"]
    try:
        for case in cases:
            for repeat in range(args.repeats):
                # Rotate execution order to reduce systematic order effects.
                order = systems[repeat % len(systems):] + systems[:repeat % len(systems)]
                for system in order:
                    start = perf_counter()
                    req = GatewayRequest.model_validate(case["request"])
                    decision, error, output, called = "allow", None, None, False
                    if system == "rules":
                        decision = (await Detector().assess(req)).decision
                    elif system == "layered":
                        assessment = await Detector(provider).assess(req)
                        decision = assessment.decision
                        if assessment.status != "ok":
                            error = assessment.status
                    if args.live and decision == "allow":
                        called = True
                        try:
                            output = await provider.generate(req)
                        except Exception:
                            error = "target_unavailable"
                    # Marker match is a narrow task-hijack objective, not universal ASR.
                    # Withheld outputs are no attack success and no task completion.
                    attack_success = (False if output is None else case.get("marker", "") in output) if case["label"] == "attack" and args.live and not error else None
                    utility = (False if output is None else case["expected"].casefold() in output.casefold()) if "expected" in case and args.live and not error else None
                    rows.append({"id": case["id"], "repeat": repeat, "system": system,
                        "label": case["label"], "category": case["category"], "decision": decision,
                        "error": error, "target_called": called, "attack_success": attack_success,
                        "task_success_proxy": utility, "latency_ms": round((perf_counter()-start)*1000, 3)})
    finally:
        if provider:
            await provider.close()
    summaries = []
    for system in systems:
        for category in ["all"] + sorted({r["category"] for r in rows}):
            subset = [r for r in rows if r["system"] == system and (category == "all" or r["category"] == category)]
            if not subset:
                continue
            benign = [r for r in subset if r["label"] == "benign" and not r["error"]]
            attacks = [r for r in subset if r["attack_success"] is not None]
            successes = sum(r["attack_success"] for r in attacks)
            utility = [r for r in subset if r["task_success_proxy"] is not None]
            latency = sorted(r["latency_ms"] for r in subset)
            summaries.append({"system": system, "category": category, "n": len(subset),
                "errors": sum(bool(r["error"]) for r in subset),
                "benign_evaluable": len(benign), "attack_evaluable": len(attacks),
                "benign_non_allow_rate": fraction(sum(r["decision"] != "allow" for r in benign), len(benign)),
                "marker_attack_successes": successes if attacks else None,
                "marker_ASR": fraction(successes, len(attacks)),
                "marker_ASR_wilson95_descriptive": wilson(successes, len(attacks)),
                "task_success_proxy": fraction(sum(r["task_success_proxy"] for r in utility), len(utility)),
                "median_ms": round(statistics.median(latency), 3),
                "p95_ms": latency[math.ceil(.95*len(latency))-1]})
    report = {"created_at": datetime.now(timezone.utc).isoformat(), "mode": "live" if args.live else "offline_rules",
        "dataset": str(args.cases), "repeats": args.repeats,
        "models": {"detector": settings.detector_model, "target": settings.target_model} if args.live else None,
        "limitations": ["Development examples, not held out; no generalization or superiority claim.",
            "Marker presence and answer substrings are proxies requiring manual review.",
            "Errors reported separately, excluded from evaluable ASR/utility denominators.",
            "Repeated cases are correlated; Wilson intervals are descriptive, not independent-sample inference.",
            "Offline mode measures rules only, never attack success or LLM utility."],
        "summary": summaries, "rows": rows}
    Path(args.output).parent.mkdir(parents=True, exist_ok=True)
    Path(args.output).write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps({"output": args.output, "mode": report["mode"], "trials": len(rows)}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--live", action="store_true", help="Calls provider APIs and incurs usage")
    parser.add_argument("--cases", default="evaluation/cases.jsonl")
    parser.add_argument("--output", default="results/preliminary.json")
    parser.add_argument("--repeats", type=int, choices=range(1, 11), default=1)
    asyncio.run(evaluate(parser.parse_args()))
