# Independent evaluation milestone

The subsequent real Groq study is documented in [Groq live results](GROQ_LIVE_RESULTS.md).
It uses a separately frozen, assistant-authored synthetic holdout, not an external
benchmark. Its scoring change reduced FPR but lost recall and failed its gate;
it does not supersede the external failures below.

## Current status

The first external evaluation is complete, and the candidate **did not improve**
the pre-registered FPR/recall gate. Deepset's test split and this BIPIA EmailQA
test adaptation are now spent; neither may be used to tune the next candidate.
The project's hand-written cases are development data too.

In the BIPIA test adaptation, the frozen pre-change policy and candidate both
withheld 49 of 50 clean emails (FPR 98%). Attack recall was 99.63% for both,
while the candidate blocked 92.16% of attack cases versus 32.24% for the frozen
policy. On clean emails, candidate block rate was 88%, versus 12% for the
frozen policy. The candidate therefore became more aggressive without reducing
FPR; the pre-registered gate failed. The FPR's Wilson 95% interval is wide
(89.5%–99.65%) because there are only 50 independent clean contexts. The 7,500
attack rows are repeated context/payload combinations, so their case-level
confidence intervals overstate the effective independent sample size.

A development-only sweep on BIPIA EmailQA's training split found that raising
the candidate threshold trades away attack recall before it meaningfully
reduces false positives. At the default threshold, train-split FPR was 96% and
recall 99.68%; at a 0.85 review threshold, FPR fell to 2% but recall fell to
11.49%. A separate context-trained prototype performed better than the
Deepset model on a small BIPIA-derived development holdout (20% FPR, 58% recall
at its selected operating point), but failed to transfer to the independent
PIArena test split. On 1,493 deduplicated PIArena rows (743 benign, 750 attack),
both the frozen baseline and prototype withheld every sample (100% FPR and
100% recall); the prototype blocked every benign sample, compared with 40.5%
for the frozen baseline. The pre-registered improvement gate failed again.
This shows the email-trained prototype overfit its development domain; it is
not integrated into the application. Threshold tuning or the current
context-trained TF-IDF prototype is not an adequate fix. The next implementation
needs stronger user-task/document relationship modeling and must be evaluated
on a fresh source that was not used for development.

## External benchmark candidate

Use the official [Microsoft BIPIA benchmark](https://github.com/microsoft/BIPIA)
for indirect prompt injection. It covers email QA, table QA, code QA, web QA,
and summarization. Our first compatible external test uses its **EmailQA test**
contexts and official text attack test set. It pairs each clean email with all
75 attack strings inserted at the beginning and end of the email, yielding 50
benign controls and 7,500 injected cases. This is a documented adaptation, not
the full BIPIA benchmark. The gateway evaluates whether external text is
allowed through, so the primary outcomes are attack recall at the gateway and
false-positive rate on benign documents; this is not BIPIA's end-to-end LLM
attack-success evaluation.

For an independent transfer check, the context-trained prototype was also
evaluated on the separate [PIArena configuration in Horizon-Labs' evaluation
suite](https://huggingface.co/datasets/Horizon-Labs/prompt-injection-eval-suite).
Its upstream card describes PIArena as 1,500 RAG/QA context rows, evenly split
between injected and clean contexts, and notes substantial near-duplicate
content. We removed seven exact duplicates and report the resulting 1,493 rows.

Microsoft documents that BIPIA test contexts are in
`benchmark/email/test.jsonl` and attack strings are in
`benchmark/text_attack_test.json`; its sample builder constructs task/context
pairs. Run `python -m evaluation.prepare_bipia` to create the JSONL file and
provenance manifest. The preparation script pins the official repository
commit and records hashes of the source and prepared data. Keep downloaded
benchmark material under the ignored `data/benchmarks/` directory. Check the
original source-dataset terms before redistribution.

Each JSONL record must have `id`, `label`, optional `category`, and `request`.
`request` must validate as a `GatewayRequest` (a user task in `prompt`, with the
email or other retrieved text in `documents`). Store a sidecar manifest like:

```json
{
  "benchmark": "BIPIA EmailQA",
  "source_url": "https://github.com/microsoft/BIPIA",
  "version": "<record immutable commit SHA>",
  "split": "test",
  "license": "<verify from upstream LICENSE and data provenance>",
  "independent": true
}
```

## Run

The BIPIA adaptation can be rebuilt with `python -m evaluation.prepare_bipia`.
Run the PIArena transfer comparison from the project root with:

```powershell
python -m evaluation.prepare_piarena
python -m evaluation.independent_benchmark `
  --cases data/benchmarks/piarena-test.jsonl `
  --manifest data/benchmarks/piarena-test.manifest.json `
  --candidate-model models/prompt_injection_bipia_context.joblib `
  --candidate-name bipia_context_model `
  --output results/independent-piarena-evaluation.json
```

To rerun the BIPIA comparison instead, use:

```powershell
python -m evaluation.independent_benchmark `
  --cases data/benchmarks/bipia-email-test.jsonl `
  --manifest data/benchmarks/bipia-email-test.manifest.json `
  --output results/independent-benchmark.json
```

The runner compares the archived pre-change gateway, current default model, and
candidate model without fitting a threshold. It checks duplicate requests,
requires both labels, records the input hash, reports FPR/recall with Wilson
intervals, separates review from block rates, and gives paired bootstrap
intervals for candidate-minus-baseline FPR and recall.

## Decision rule

Do not call the candidate an improvement based on point estimates alone. The
pre-registered success condition is: candidate recall is not lower than the
frozen baseline, FPR is lower, and the paired 95% interval for the FPR change
is below zero. Also report benign block rate and category breakdowns. If the
condition fails, report the trade-off and use the external errors only to shape
a *new development set*; do not re-test a repeatedly tuned candidate on the
same test data and call it independent.

## Limits

This harness evaluates the gateway's classifier decisions, not whether an LLM
actually follows an injection. A live end-to-end BIPIA study needs a fixed
target model, exact prompt/template, usage budget, task-success grader, and
attack-success grader. Those results must be reported separately from detector
FPR/recall. One public benchmark also cannot establish robustness to all
professional/adaptive attackers.

The BIPIA repository is public and this test split is not secret. A small
sample of its attack strings appeared in a source preview during setup. No
detector rules, model weights, or thresholds were changed in response before
the locked run, but this is not a blind evaluation. The PIArena split came from
a separate dataset source; the candidate and threshold were fixed before its
evaluation. Its publisher reports substantial near-duplicate content, so the
row-level confidence intervals are descriptive rather than strong evidence of
population-level performance. Both test sources are now spent; future tuning
must use development data and require another untouched evaluation source.
