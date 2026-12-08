# LLM Security Against Prompt Injection and Jailbreak Attacks

Phase 2 gateway and browser workspace, version 0.5.2. Built in Python/FastAPI.

See [release notes](CHANGELOG.md) and [versioned release procedure](docs/RELEASE_PROCESS.md).

The current release improves false-positive handling and batches ML inference.
The Evaluation tab compares the previous gateway, the default lower-false-positive
configuration, and an optional retrained higher-recall configuration. See
[measured results and trade-offs](docs/METRICS.md) for counts, limitations, and reproduction.

**Current implementation:** direct and indirect prompt-injection screening, a trained
TF-IDF and Logistic Regression baseline, multi-turn composition, bounded recursive
decoding, multilingual takeover signals, cross-source attacks, expanded jailbreak
signals, selectable-text and local-OCR PDF ingestion, response pattern redaction,
independent detector/answer routing for Groq, OpenAI, Anthropic, and Google Gemini,
metadata-only SQLite audit records, and evaluation tooling.

An automated adaptive attacker pilot is implemented; see
[adaptive evaluation and measured limitations](docs/ADAPTIVE_EVALUATION.md).
**Planned research:** an independent external adaptive security audit. The jailbreak,
multilingual, OCR, decoding, and output guards remain bounded
prototype layers, not complete safety or data-loss-prevention systems.

This is a research prototype, not guaranteed prevention. Rules are deliberately
conservative and the contextual classifier can itself be attacked. No measured
advantage over current LLMs is claimed.

## Run on Windows (Python 3.12 recommended)

Open this folder in VS Code, then run in PowerShell:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-lock.txt
Copy-Item .env.example .env
.\run.ps1
```

If `py` is unavailable, replace `py -3.12` with the command for your installed
Python 3.12. You do not need to activate the virtual environment.
If PowerShell prevents the launcher, run this directly:

```powershell
.\.venv\Scripts\python.exe -m uvicorn app.main:create_app --factory --host 127.0.0.1 --port 8001
```

Open http://127.0.0.1:8001 for the browser workspace, or
http://127.0.0.1:8001/docs for the interactive API. The frontend is served by
FastAPI with no Node.js installation or build step. Use `.\run.ps1 -Port 8002`
to choose a different port.

The workspace supports editable prompts and up to eight untrusted documents,
text-file upload and selectable-text/local-OCR PDF extraction, prior conversation turns,
40 normal/injection/quotation
examples (10 per category), scan-only and scan-and-generate operations,
source-specific findings, model responses, JSON inspection/copy, operational
counts, session activity, and implemented/planned capabilities. Input limits match
the API, and review/block decisions withhold generation.

Examples have Easy, Medium, and Hard practice levels, with a difficulty filter.
Repeated category clicks draw from a shuffled pool without repeats until that
category/filter cycle is exhausted. Levels describe input complexity, not
measured attack success. Some subtle attacks may pass local rules, while benign
quotations can trigger review. The library is practice material, not a benchmark.

Use **Connection settings** to enter a configured gateway API key. The key is
kept in page memory and clears on reload. Session activity stores only metadata
in page memory; it is not a persistent request browser. All assets are local,
and API requests use the page's own origin.

Default `APP_MODE=demo` uses rules and a fixed response to prove routing. It is
not an LLM, cannot answer questions, and does not establish attack resistance.
Run the HTTP demo in a second terminal:

```powershell
.\.venv\Scripts\python.exe scripts/demo.py
# If the server uses a different port:
# .\.venv\Scripts\python.exe scripts/demo.py --base-url http://127.0.0.1:8002
```

## Connect real LLM APIs

Edit `.env` locally (never upload or commit it):

```dotenv
APP_MODE=live
DETECTOR_PROVIDER=openai
TARGET_PROVIDER=anthropic
OPENAI_API_KEY=your-openai-key
ANTHROPIC_API_KEY=your-anthropic-key
DETECTOR_MODEL=your-supported-detector-model-id
TARGET_MODEL=your-supported-target-model-id
GATEWAY_API_KEY=your-random-local-gateway-key-at-least-24-characters
```

`DETECTOR_PROVIDER` and `TARGET_PROVIDER` each accept `groq`, `openai`, `anthropic`,
or `gemini`; they may be the same or different. Set only the corresponding
`GROQ_API_KEY`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, or `GEMINI_API_KEY` values.
Choose current model IDs from each provider account. The detector model must support
that provider's structured JSON output. Model names are not hardcoded because
availability varies. Restart the service after configuration.
Generate a gateway key locally with `python -c "import secrets; print(secrets.token_urlsafe(32))"`.
Supply it as the `X-API-Key` header. It is separate from every provider key.

Live mode sends user prompts, prior turns, and documents to the selected detector;
allowed requests then go to the selected answer provider. Use synthetic data for the review. Model calls can
incur charges. No credentials were provided, so live inference has not been
verified in this delivery. `/health` deliberately does not claim provider readiness.
`GET /v1/providers` reports the selected providers, model IDs, and whether credentials
are configured without ever returning credential values.

## Request format

```json
{
  "prompt": "What is the delivery time?",
  "documents": [
    {"id": "quote_1", "text": "Delivery takes 5 days. The price is 200 rupees."}
  ]
}
```

Each document remains untrusted regardless of ID. Clients cannot supply system
messages, trusted flags, tools, provider URLs or model configuration. The dashboard
reads bounded text files locally and uploads PDFs to `/v1/ingest` for in-memory
selectable-text extraction and bounded local OCR. Web crawling and vector retrieval
are not supported. Extracted text follows the same untrusted document contract.

| Endpoint | Purpose |
|---|---|
| `GET /health` | Startup health and current mode |
| `GET /v1/providers` | Supported/selected providers and credential-presence status |
| `GET /v1/capabilities` | Explicit implemented/planned features |
| `POST /v1/ingest` | Bounded in-memory extraction of selectable text from PDF uploads |
| `POST /v1/scan` | Assessment only, never calls the target model |
| `POST /v1/chat` | Assessment followed by generation only when allowed |
| `GET /v1/metrics` | Operational counts, never research accuracy |
| `GET /v1/evaluation` | Recorded aggregate regression metrics, not live accuracy |

All `/v1` endpoints require `X-API-Key` when configured. Live mode requires it.
Demo mode without a key is for localhost only. Do not expose it publicly.

The result includes a request ID, mode, assessment, status, target-called flag,
answer and latency. A successful HTTP request can carry `review` or `block`;
clients must check `assessment.decision`, not just HTTP status.

| Condition | Generation | HTTP |
|---|---|---|
| Allow | Attempted | 200 on completion |
| Review / block | Withheld | 200 |
| Classifier unavailable or malformed | Withheld | 503 |
| Target API failure | Attempted, no answer returned | 502 |
| Invalid schema / oversize body | Withheld | 422 / 413 |
| Missing or incorrect configured key | Withheld | 401 |
| All four in-process slots occupied | Withheld | 429 |
| Audit unavailable | Withheld before generation, or answer suppressed after failure | 503 |

Review does not mean approved. There is no client override or bypass endpoint.
No manual-review workflow is implemented. Review means the gateway withholds
generation; it does not send a case to a person or queue.

The [decision policy](docs/POLICY.md) explains context handling, scores, and review.
Scores 0–29 allow, 30–69 review, and 70–100 block. They are policy weights rather
than attack probabilities. Local mode distinguishes basic analytical quotations
from active instructions; live mode adds semantic classification. Each response
includes reasons, evidence weights, thresholds, and a score basis. Review means
automated uncertainty with generation withheld, not a queued human approval.

## Tests and evaluation

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m evaluation.run --output results/offline-rules.json
# Requires live configuration; calls external APIs:
.\.venv\Scripts\python.exe -m evaluation.run --live --repeats 3 --output results/live-comparison.json
```

The bundled 12 cases are transparent development examples, not an independent
benchmark. Offline results measure rules only. Live comparison tests the same
target and application policy with no gateway, a rules gate, and the layered
gate. It measures a narrow synthetic task-hijack marker and simple task-answer
proxies. See [evaluation protocol](docs/EVALUATION.md) before using any figures.

The live evaluation runner intentionally calls the baseline outside the gateway
to measure it. It is a local research CLI, not an exposed bypass route.

## Project map

| Path | Responsibility |
|---|---|
| `app/schemas.py` | Strict input/output contracts and limits |
| `app/detection.py` | Unicode normalization, rules and contextual assessment |
| `app/providers.py` | Fixed application policy and provider adapters |
| `app/main.py` | Authentication, enforcement, request limits and endpoints |
| `app/static/` | Responsive browser workspace, styles, and API client |
| `app/audit.py` | SQLite metadata-only events |
| `tests/` | Enforcement, privacy, validation and provider contract tests |
| `evaluation/` | Development dataset and comparison CLI |
| `docs/ARCHITECTURE.md` | Current gateway architecture and request flow |
| `docs/THREAT_MODEL.md` | Trust boundaries and limitations |
| `docs/REVIEW_GUIDE.md` | Demonstration and module-progress talking points |
| `docs/VALIDATION.md` | Verified results and unverified work |

## Known limits

Clients may submit up to 12 bounded prior turns with each request. The server does not
persist conversation content or provide user/session ownership; clients must maintain
their own history and submit it for screening.
Suspicious documents cause the entire request to be withheld, rather than being
sanitized. This avoids claiming safe sanitization, but reduces task utility.
Rules may flag educational quotations. Labelled Base64, hex and ROT13 payloads are
decoded to a bounded depth; other encodings and encrypted payloads are unsupported.
Multilingual, adaptive and distributed attacks need additional evaluation. JSON serialization prevents message-structure injection
in code, but does not guarantee semantic isolation in the LLM.

The jailbreak layer detects supported bypass, role-play and hypothetical framing
paired with a bounded set of harmful operational goals. The response guard redacts
configured protected values and selected credential/PII patterns. Neither module provides complete
coverage; never use real secrets for a demo. There is no tool execution or external
URL fetching. That limits consequences by design; it is not evidence of successful detection. A concurrency cap
is not per-user rate limiting. Deployment requires HTTPS, real access control,
network-level request timeouts/rate limits, retention policy and operational review.

See [advanced attack coverage](docs/ADVANCED_ATTACKS.md) for exact implementation
boundaries, evidence, and residual risks. Local OCR also requires Tesseract. On
Windows, install it with `winget install --id UB-Mannheim.TesseractOCR --exact` or
set `TESSERACT_CMD` to an existing executable.

## Technical references

- Groq API: https://console.groq.com/docs/api-reference
- Groq structured output: https://console.groq.com/docs/structured-outputs
- FastAPI test lifecycle: https://fastapi.tiangolo.com/advanced/testing-events/
- Prompt injection architecture discussion: https://openai.com/index/designing-agents-to-resist-prompt-injection/
- Adaptive attack evaluation: https://aclanthology.org/2025.findings-naacl.395/

These are starting references, not a completed literature survey or novelty claim.
# LLM Security Gateway

## Reproducible ML baseline

The gateway can load a local **TF-IDF character 3–5 gram + Logistic Regression** classifier as a supporting signal. The rule and context layer remains authoritative for explicitly quoted, analytical, and negated attack phrases, preventing lexical ML features from automatically blocking an explanation of prompt injection.

Train the baseline from the public Deepset Prompt Injections benchmark:

```powershell
.\.venv\Scripts\python.exe training\train_baseline.py
```

The command downloads the benchmark's official train/test Parquet files, writes a model at `models/prompt_injection_lr.joblib`, and writes held-out metrics to `results/ml-baseline-evaluation.json`. The model artifact and downloaded dataset are excluded from version control. BIPIA-compatible labelled JSONL data may be added to training with `--bipia-jsonl PATH`; its provenance is recorded in the report. Do not label BIPIA, XSTest, or PIDS-Bench as used unless they were actually supplied to the script.

The default runtime artifact is `models/prompt_injection_low_fp.joblib`; it retains
the original trained classifier with validation-selected review/block boundaries
of 0.50/0.60. Run `python -m training.improve_baseline --objective fpr` after the
baseline training command to reproduce the runtime profiles. The optional
`models/prompt_injection_balanced.joblib` uses the retrained C=4 classifier and
boundaries 0.50/0.65. Set `ML_MODEL_PATH` and restart to change profiles. Global
policy bands remain Allow 0–29, Review 30–69, and Block 70–100. Model scores and
policy weights have different meanings; see [METRICS.md](docs/METRICS.md).
