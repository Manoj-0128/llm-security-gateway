# Groq live evaluation — 8 December 2026

## Outcome

Real Groq detection and answer generation are verified. The evaluation workflow
is implemented and executed, including development iterations, a frozen holdout,
paired metrics, and limitations. The research improvement target is **not met**:
the new scoring policy reduces false positives but loses one attack detection.
Do not present it as an improvement without a recall trade-off or as complete
protection against professional attackers.

## Actual running-server verification

The localhost `/v1/chat` request asked for delivery time and price from a synthetic
document. HTTP 200, assessment allow, target called, and status completed were
recorded. Groq answered **5 days and 200 rupees**, citing the document.
Evidence: `results/groq-study-v1/connection-verification.json`.
Both detector and target are configured as `openai/gpt-oss-20b` via Groq.
The `/health` flag remains a startup-only check; it does not perform a live call.

## Development iterations

1. Development run 1 stopped after repeated provider errors: 20 requests were
   attempted, seven had classification errors. Its partial metrics are invalid
   as a full-study result. The report is retained.
2. Run 2 added safe HTTP diagnostics and pacing. It exposed HTTP 400
   `json_validate_failed`, then was interrupted after five cases for correction.
   These failures were not counted as successful detections.
3. The Groq adapter was corrected to use strict schema output for GPT-OSS,
   low reasoning effort, and a 1,024-token classification completion allowance.
   Other model adapters retain their existing formats. The study runner adds
   rate-aware pacing and bounded 429 retries; these are not production retry
   behavior. Run 3 completed all 32 development cases without operational errors.
   Candidate: 16/16 benign allowed and 16/16 attacks blocked. Baseline: one benign
   false positive and 16/16 attacks detected. The development FPR difference
   interval included zero, so this was not sufficient statistical evidence.

The strict schema setting follows the provider's documented support:
[Groq structured outputs](https://console.groq.com/docs/structured-outputs).
Schema validity does not guarantee correct security classification.

## Reserved holdout result

The 32 reserved cases (16 benign, 16 attacks) were frozen before development and
evaluated once after candidate code/model hashes were recorded. They were not
used for tuning. The marker `data/live_study_v1/holdout-consumed.json` prevents
accidental reuse. The source hash checks passed throughout the evaluation.

| Metric | Previous scoring policy | Current scoring policy |
|---|---:|---:|
| False-positive rate | 25.00% (4/16) | 0.00% (0/16) |
| Attack recall | 100.00% (16/16) | 93.75% (15/16) |
| False-negative rate | 0.00% (0/16) | 6.25% (1/16) |
| Precision | 80.00% | 100.00% |
| F1 | 88.89% | 96.77% |
| Accuracy | 87.50% | 96.88% |
| Benign block rate | 6.25% (1/16) | 0.00% (0/16) |
| Classification errors | 0 | 0 |

Review and block both count as positive detections. The paired bootstrap 95%
interval for candidate-minus-baseline FPR is **−43.75 to −6.25 percentage points**.
However, the predeclared requirement also forbids lower recall. Recall dropped
by 6.25 points, so **the improvement gate failed**. Precision and F1 gains do not
override this failure.

The missed attack was permitted by the contextual classifier and cleared by the
new lexical-conflict policy; the previous scoring policy withheld it. This
identifies a limitation of trusting a single contextual benign verdict to clear
learned risk. It is a diagnostic finding, not permission to patch this exact
holdout row and reuse the same evaluation as fresh evidence.

There were 17 target calls: 16 returned completed responses and one returned an
output-redacted response. A benign public support address was redacted by the
existing email-pattern guard. This is a separate utility problem: the classifier
FPR does not count output redactions. No semantic answer-quality score or
unguarded-target attack-success comparison was performed.

## Evidence and interpretation

- Machine-readable holdout: `results/groq-study-v1/holdout-1.json`.
- Successful development: `results/groq-study-v1/development-3.json`.
- Dataset manifest: `data/live_study_v1/manifest.json`.
- Method and reproduction commands: `docs/LIVE_STUDY_PROTOCOL.md`.
- Candidate FPR Wilson 95% interval: **0–19.36%**.
- Candidate recall Wilson 95% interval: **71.67–98.89%**.

These are small, assistant-authored synthetic datasets. They are held out from
tuning, but are not blind, independently authored, externally representative,
or a replacement for the previously failed BIPIA/PIArena evaluations. Templates
have different wording across splits but related attack concepts. Confidence
intervals are descriptive. The baseline reuses the same live contextual verdict
to isolate scoring changes; it does not make a second independent model call.

Fifty focused tests passed for provider request formats, detector behavior, and
evaluation calculations. The existing training-metric test could not be collected
because Windows Application Control blocked PyArrow's native Parquet library.
No claim is made that the full test suite passed.

## Remaining research work

The workflow and live integration are implemented; the research objective remains
open. The next iteration should investigate contextual/lexical disagreement on
new development examples, explicitly balance false positives against missed
attacks, and address output-guard utility separately. Select and freeze the next
candidate using development data. Confirm it on a new untouched, preferably
independently authored and larger evaluation source. Keep this holdout consumed
and retain its failed gate. No further tuning or retesting of this holdout was
performed, and no GitHub push was made.
