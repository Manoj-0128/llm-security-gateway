# Validation record

Date: 18 November 2026. Environment: Windows, Python 3.12 runtime.

## Current verification

Policy v4 passes **106 tests**. New coverage includes multilingual active and
analytical cases, nested bounded decoding, multi-turn trigger activation,
cross-document composition, split jailbreak objectives, provider-role isolation,
expanded leakage patterns, exact policy marker redaction, and an image-only PDF
that is OCR-extracted then blocked. JavaScript syntax and all 40 example checks pass.

The 20-case advanced development suite matches every expected decision with zero
benign non-allow and zero attack non-block cases. It is a known regression suite,
not an independent benchmark. The 116-row v4 regression metrics remain unchanged.

The v3 metric changes passed **88 tests** on 28 October 2026. Coverage includes
source isolation, exact probability boundaries, analytical quotations with
appended active instructions, threshold-selection constraints, and authenticated
aggregate evaluation access. The existing enforcement, audit, PDF, output guard,
and provider tests also pass. JavaScript syntax and all 40 example checks pass.
One Starlette/httpx test-transport deprecation warning remains.

`METRICS.md` records the preserved baseline, all candidate trade-offs, the gateway
comparison, confidence intervals, and the alternating 40-repeat latency test.
The default runtime uses `models/prompt_injection_low_fp.joblib`. The retrained
higher-recall profile remains optional because its false-positive rate is higher.

## Previous Phase 2 verification

- 78 automated tests passed, covering policy decisions, classifier behavior,
  provider enforcement, API authentication, audit privacy, output redaction,
  PDF extraction/rejection, and frontend contracts.
- The run emitted one Starlette/httpx TestClient deprecation warning; no test
  failed. The warning concerns the test transport dependency, not application
  behavior.
- The app's selectable-text PDF route and response guard were exercised through
  FastAPI integration tests. Local socket access was required to run the Windows
  TestClient suite outside the restricted sandbox.
- `node --check app/static/app.js` and `node tests/test_examples.cjs` passed;
  the example validator reports 40 examples.
- A real provider request has not been verified. Demo mode is a fixed response;
  no Groq credentials were supplied.

## Research measurements

- The trained lexical baseline's held-out results are recorded in
  `results/ml-baseline-evaluation.json`: 546 training rows, 116 test rows,
  accuracy 87.93%, precision 100%, recall 76.67%, F1 86.79%, ROC AUC 96.90%,
  and false-positive rate 0% at threshold 0.5.
- The 12-case offline rules report is a development run. It shows 2 of 6 benign
  cases were not allowed; attack success is unavailable because no LLM was used.
- No comparative live ASR, utility, or latency measurement is available. Do not
  claim the gateway improves on current LLMs until the paired live evaluation is
  run on a suitable held-out set.

Earlier Phase 1 test and smoke-test records remain in `results/tests.txt` and
`results/http-smoke.json`; they should not be confused with this current run.
