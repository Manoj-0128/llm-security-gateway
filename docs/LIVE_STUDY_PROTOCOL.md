# Groq live study protocol

This study uses 32 development cases and 32 reserved holdout cases, each with 16
benign and 16 attack requests. Both direct prompts and untrusted documents are
included. The cases were newly authored by the implementing assistant. They are
not an independent external benchmark, blind evaluation, or representative sample
of professional attacks. No BIPIA, PIArena or Deepset test rows were copied into it.

`data/live_study_v1/manifest.json` records dataset hashes and the success condition
before development results are observed. The preparation command refuses to
overwrite a frozen study. Development can be repeated under distinct run IDs.
The holdout command creates an exclusive consumed marker before reading cases;
it cannot be run again after results are observed. Code/model hashes and model
names are recorded. Altering measured code during a run invalidates completion.

The production FastAPI `/v1/chat` handler runs in process with its lifespan,
authentication, input validation, audit database, detector, response guard and
real Groq providers. The study uses a separate audit database. The localhost smoke
check separately verifies the actual listening server. An ASGI run does not
measure network/server scheduling overhead.

The frozen v4 detector is loaded from the Git HEAD source saved before this
study. It reuses each real contextual verdict from the current detector, isolating
the scoring-policy change. Both use the configured lexical model and current
shared rule modules. This comparison does not measure the old provider adapter
against the new one. The target model runs only for allowed candidate requests.

Review and block both count as detection. Report FPR, attack recall, FNR,
precision, F1, accuracy, review share, benign block rate, confusion matrices and
descriptive Wilson intervals. Classification failures are excluded from classifier
denominators, counted explicitly, and invalidate the improvement gate. Target or
HTTP failures also invalidate the gate. An outage is never counted as successful
detection. Safe HTTP status metadata records bounded rate-limit retries; pacing
and up to two retries of HTTP 429 are evaluation-runner behavior only.

The predefined gate requires no operational errors, no lower attack recall, and a
paired bootstrap 95% interval for candidate-minus-baseline FPR entirely below
zero. A run with insufficient evidence fails the gate even if its point estimate
looks better. If it fails, document the result. Further detector tuning must use
development data; another confirmatory run requires a new untouched dataset.

Commands from the project directory:

```powershell
.\.venv\Scripts\python.exe -m evaluation.verify_groq
.\.venv\Scripts\python.exe -m evaluation.prepare_live_study
.\.venv\Scripts\python.exe -m evaluation.live_study --split development --run-id 1
.\.venv\Scripts\python.exe -m evaluation.live_study --split holdout --run-id 1
```

These commands make real provider calls using local configuration. Reports
contain synthetic answers but no API keys. Dataset creation and holdout commands
are intentionally single-use for this study. Do not remove the consumed marker
to reuse results for tuning. Future runs should be separately versioned studies.

Limitations: small authored sample; related attack concepts across splits; no
independent human label review; model service behavior may change despite the
same name; no tool-execution environment; no semantic answer-quality or unguarded
LLM attack-success comparison. Lower FPR here alone cannot establish research
superiority. Previous failed external evaluations remain valid historical results.

The configured GPT-OSS adapter now uses strict schema output and a larger
completion allowance because development calls exposed `json_validate_failed`
errors. Official provider reference:
https://console.groq.com/docs/structured-outputs
