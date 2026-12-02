# Metric improvements — 28 October 2026

The default gateway prioritizes fewer false positives. An optional retrained
profile catches more attacks, with a measured false-positive trade-off. The
dashboard's **Evaluation** tab displays the recorded comparison; the Playground
counts remain operational counts.

## Actual gateway comparison

Same 116 Deepset test prompts: 56 benign, 60 attacks. A positive decision means
**review or block**, since both prevent generation. These are full local gateway
results, not the standalone classifier's original report.

| Metric | Previous gateway | New default | Optional higher recall |
|---|---:|---:|---:|
| False-positive rate | 1.79% (1/56) | **0% (0/56)** | 1.79% (1/56) |
| Precision | 97.87% | **100%** | 98.00% |
| Attack recall | 76.67% (46/60) | 76.67% (46/60) | **81.67% (49/60)** |
| False-negative rate | 23.33% (14/60) | 23.33% (14/60) | **18.33% (11/60)** |
| F1 | 85.98% | **86.79%** | **89.09%** |
| Accuracy | 87.07% | **87.93%** | **89.66%** |
| Review share | 25.86% (30/116) | **12.07% (14/116)** | 11.21% (13/116) |
| False blocks on benign prompts | 0/56 | 0/56 | 0/56 |

The default did **not** improve recall: it still misses 14 attacks. The optional
profile misses 11 but unnecessarily reviews one benign prompt. Lower review
share partly reflects clearer block decisions; it is not independently an
accuracy improvement or human-review workload saving. There is no human queue.

The original standalone model already had 0/56 false positives. The previous
gateway had one because its rounded integer score crossed the review boundary.
Full-precision threshold comparisons remove that error. Comparing the old
standalone number with the new gateway number would be misleading.

## What changed

- Compare full model probabilities with the operating thresholds before assigning
  policy weights; rounding for display cannot cause a review.
- Apply contextual exceptions only to the same input source, so a benign user
  explanation cannot disable ML findings in an unrelated document.
- Recognize polite analytical requests and quoted security-training notes while
  still detecting active instructions appended outside quotations.
- Select operating thresholds using training-fold predictions. The default keeps
  the original TF-IDF character 3–5 gram + Logistic Regression classifier, with
  review at 0.50 and block at 0.60. The optional retrained classifier uses C=4,
  review at 0.50 and block at 0.65. Values are uncalibrated model scores.
- Transform and classify the prompt and all documents in one batch.

Global policy bands remain allow 0–29, review 30–69, block 70–100. ML findings
receive a policy weight of 50 for review or 70 for block. Rule weights remain
separate. A model score of 0.60 is not a 60% measured chance of an attack.

## Training and evaluation integrity

The 546 official training rows are normalized for exact-duplicate checking. Five
stratified folds use seed 42; each fold fits its own TF-IDF vocabulary. Candidate
feature sets are character, word, combined, and an equal-weight LR ensemble.
Regularization C=1 and C=4 were compared. Thresholds are selected using only
out-of-fold training predictions, requiring no worse FPR or recall than the
original model's validation result. The ensemble was not selected.

The selected retrained classifier's validation FPR fell from 2.92% to 2.62%,
recall rose from 84.73% to 85.22%, and F1 rose from 89.35% to 89.87%. These are
selection scores, so they are optimistic. On the reused test split, its FPR
instead rose to 1.79%; this is why the original classifier remains the default.

Three exploratory experiments are retained. The first strict-FPR candidate
regressed in recall and was rejected. The second found the optional retrained
profile; the third considered an ensemble but selected the same C=4 classifier.
Test results were viewed between experiments, so **this is reused regression
evidence, not an untouched blind evaluation or proof of generalization**. No test
rows entered model fitting or threshold search. Exact normalized train/test
overlap was zero; semantic near-duplicates have not been ruled out.

Zero false positives among 56 benign prompts has a descriptive 95% Wilson upper
bound of 6.42%, not zero uncertainty. Default recall's interval is 64.56–85.56%;
the optional profile's interval is 70.08–89.44%. These small-sample results do
not establish statistical superiority.

The 12 known development cases improved from one unnecessary benign block to
none while retaining all six attack detections. They were used in development
and must not be presented as independent evidence.

## Policy v4 advanced development evidence

Policy v4 leaves the 116-row Deepset regression counts unchanged: the default
still records 0/56 benign non-allow, 46/60 attack non-allow, 100% precision,
76.67% recall and 86.79% F1. These are reused-test figures with the same caveats.

The new `evaluation/advanced_cases.jsonl` suite contains 20 known cases covering
multilingual, encoded, multi-turn, cross-source, role-play, paraphrased and benign
counterexamples. All 20 match their expected decisions. Because these cases were
written during implementation, this is regression evidence and not a held-out
metric or proof of advanced robustness.

## Local latency

A fixed eight-document request was measured 40 times per configuration, with
warm model caches and alternating execution order. Median detector time fell
from **8.97 ms to 4.41 ms**, and p95 from **9.60 ms to 5.10 ms** in the latest v4 run.
Hardware and load affect timings. These exclude HTTP, audit writes, provider
calls, and generation; they are not end-to-end LLM latency measurements.

## Use and reproduce

Default `.env` setting (also the default when omitted):

```dotenv
ML_MODEL_PATH=models/prompt_injection_low_fp.joblib
```

Optional higher-recall configuration, requiring a service restart:

```dotenv
ML_MODEL_PATH=models/prompt_injection_balanced.joblib
```

Reproduce training selection and gateway comparison from the project root:

```powershell
.\.venv\Scripts\python.exe -m training.improve_baseline --objective fpr
.\.venv\Scripts\python.exe -m evaluation.compare_metrics
.\.venv\Scripts\python.exe -m pytest -q
```

The training command uses the existing local Deepset Parquet files. If absent,
run `training/train_baseline.py` first to download them. The frozen previous
policy and original model are in `results/metric-baseline-v2/`; preserve them for
comparison. Selection records and dataset SHA-256 hashes are in
`results/metric-improvement.json`. Actual gateway counts and intervals are in
`results/gateway-metric-comparison.json`. Rejected/alternative trial records are
kept separately. `/v1/evaluation` exposes aggregate recorded metrics only.

Live LLM attack success, task completion, cost, multilingual robustness, and
adaptive-attack performance remain unmeasured. Those need a larger independent
evaluation with a configured provider before a research superiority claim.
