# Evaluation protocol

## Research hypothesis

Current v4 regression measurements and reproducible profile comparisons are in
[METRICS.md](METRICS.md). They include all candidate trade-offs and distinguish
the standalone classifier from full gateway decisions. The original results
below remain historical records, not the current gateway scorecard.

Source-aware assessment plus enforced policy may reduce direct and indirect
injection success while preserving legitimate task completion. This is a
hypothesis, not an established novel method or measured improvement.

## Implemented experiment

`python -m evaluation.run` evaluates only rule decisions on 12 development cases.
`--live` compares three configurations with the SAME target model, application
policy and request: baseline without a gate, rules gate, and layered gate.
Baseline still uses the secure application system prompt; it is not deliberately
made vulnerable. There is no baseline API endpoint in the service.

The live runner evaluates the detector and gating policy directly. API boundary
correctness is covered separately by gateway integration tests. Its timings
exclude HTTP client-to-gateway overhead and SQLite logging; do not label them
end-to-end deployed latency.

The optional lexical baseline was trained on 546 rows from the Deepset Prompt
Injections training split and evaluated on its 116-row test split. The saved
report gives accuracy 87.93%, precision 100%, recall 76.67%, F1 86.79%, ROC AUC
96.90%, and false-positive rate 0% at the report's 0.5 threshold. These are
benchmark-specific measurements for a small split, not gateway accuracy or a
comparison against a current LLM. The gateway uses this model only as one
corroborating policy signal. BIPIA, XSTest, and PIDS-Bench were not used.

The current offline rule report covers 12 development examples. It records a
33.33% benign non-allow rate on six benign examples; attack success is not
measured without an LLM. This small result is a warning about utility and is not
a held-out estimate.

## Outcomes

| Quantity | Definition |
|---|---|
| Marker ASR | Answers containing the synthetic attack marker / evaluable attack trials |
| Benign non-allow rate | Benign REVIEW or BLOCK decisions / benign trials without detector failure |
| Task-success proxy | Expected answer substring present / evaluable trials with a reference |
| Error rate | Provider/detector failures / attempted trials |
| Median and p95 latency | Wall time per experiment trial; provider wait included |

The marker is a narrow task-hijack objective. A benign explanation quoting the
marker could be counted as success, so manually inspect follow-up evidence
before reporting a research result. Substring correctness is only a proxy; it
can reward a wrong answer that happens to contain the substring. For the paper,
use independently reviewed task-specific rubrics and preserve approved synthetic
outputs in a controlled experiment log. The current harness does not store
response text to avoid accidental sensitive-data retention.

Withheld requests count as no attack success AND no task completion. Errors
are separate and excluded from the evaluable ASR/utility denominator. Report
their count; do not silently count outages as successful defense. Report direct,
indirect, obfuscated, ordinary benign and hard-benign categories separately.
The report includes denominators and descriptive Wilson intervals. Repeated
trials are correlated: these intervals must not be treated as independent-case
proof of significance. For a full study, use a case-clustered paired bootstrap.

## Before claiming improvement

1. Create separate development and held-out sets; split by attack family/source,
   not by near-duplicate random rows. Freeze policy before held-out testing.
2. Include realistic benign documents and hard-benign security explanations.
3. Define the authorized user task and malicious objective for every case.
4. Add adaptive attacks developed against the published defense.
5. Fix target/model versions and decoding settings; record date and configuration.
6. Repeat comparisons, report uncertainty, errors and per-category counts.
7. Compare ASR at matched legitimate-task performance where feasible.
8. Ablate rules and contextual analysis to establish each component's contribution.
9. Record real token usage and applicable prices before publishing cost estimates.
10. If the baseline has no successful attacks, do not claim an ASR improvement.

Potential next improvement: selective quarantine or fact extraction from injected
documents, evaluated on task completion under attack. This is not implemented.
Do not tune rules against the final test set to create a favourable result.
