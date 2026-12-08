import asyncio
import secrets
import sqlite3
import io
import json
from contextlib import asynccontextmanager
from time import perf_counter
from uuid import uuid4
from pathlib import Path
from fastapi import FastAPI, Depends, Header, HTTPException, Request, UploadFile, File
from fastapi.responses import JSONResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from .config import Settings, SUPPORTED_PROVIDERS
from . import __version__
from .schemas import GatewayRequest
from .detection import Detector, VERSION
from .providers import ProviderRouter, DemoProvider, PROTECTED_POLICY_MARKERS
from .audit import Audit
from .output_guard import scan_and_redact
from .ocr import extract_ocr_pages, ocr_ready, MAX_OCR_PAGES

TITLE = "LLM Security Against Prompt Injection and Jailbreak Attacks"
EVALUATION_REPORT = Path(__file__).resolve().parents[1] / 'results' / 'gateway-metric-comparison.json'
ADVANCED_EVALUATION_REPORT = Path(__file__).resolve().parents[1] / 'results' / 'advanced-development-evaluation.json'


class BodyLimit:
    """Bound actual received bytes, including chunked bodies, before JSON parsing."""
    def __init__(self, app, limit=200_000):
        self.app, self.limit = app, limit

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        messages, size = [], 0
        limit = 5_500_000 if scope.get("path") == "/v1/ingest" else self.limit
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            size += len(message.get("body", b""))
            if size > limit:
                return await JSONResponse({"detail": "Request body too large"}, 413)(scope, receive, send)
            messages.append(message)
            if not message.get("more_body", False):
                break
        async def replay():
            return messages.pop(0) if messages else await receive()
        await self.app(scope, replay, send)


def create_app(settings=None, provider=None, detector=None):
    settings = (settings or Settings.from_env()).validate()

    @asynccontextmanager
    async def lifespan(app):
        app.state.provider = provider or (ProviderRouter(settings) if settings.mode == "live" else DemoProvider())
        app.state.detector = detector or Detector(app.state.provider if settings.mode == "live" else None,
                                                   settings.ml_model_path)
        app.state.audit = Audit(settings.audit_db)
        app.state.capacity = asyncio.Semaphore(4)
        yield
        await app.state.provider.close()

    app = FastAPI(title=TITLE, version=__version__, lifespan=lifespan,
        description="Prompt-injection gateway with input screening and response leakage pattern checks.")
    app.add_middleware(BodyLimit)
    frontend = Path(__file__).resolve().parent / "static"
    app.mount("/static", StaticFiles(directory=frontend), name="static")

    @app.get("/", include_in_schema=False)
    async def frontend_index():
        return FileResponse(frontend / "index.html", headers={"Cache-Control": "no-cache"})

    async def authorize(x_api_key: str = Header(default="")):
        if settings.gateway_key and not secrets.compare_digest(x_api_key, settings.gateway_key):
            raise HTTPException(401, "Invalid API key")

    @app.get("/health")
    async def health():
        return {"status": "ok", "mode": settings.mode, "version": __version__, "policy_version": VERSION,
                "detector_provider": settings.detector_provider if settings.mode == "live" else None,
                "target_provider": settings.target_provider if settings.mode == "live" else None,
                "live_provider_verified": False, "ocr_ready": ocr_ready(),
                "note": "Health confirms service startup, not provider availability or security effectiveness."}

    @app.get("/v1/capabilities", dependencies=[Depends(authorize)])
    async def capabilities():
        implemented = ["text_request_validation", "direct_and_indirect_screening",
                "optional_tfidf_logistic_regression_baseline", "allow_review_block_enforcement",
                "contextual_jailbreak_bypass_screening", "multiturn_history_screening",
                "bounded_recursive_decoding", "multilingual_takeover_signals",
                "cross_source_composition_screening", "pdf_text_ingestion",
                "response_secret_and_pii_pattern_redaction", "metadata_only_audit",
                "independent_detector_and_target_routing", "groq_provider_adapter",
                "openai_provider_adapter", "anthropic_provider_adapter", "gemini_provider_adapter",
                "automated_adaptive_attack_evaluation"]
        if ocr_ready():
            implemented.append("local_OCR_for_scanned_PDFs")
        planned = ["independent_external_adaptive_security_audit"]
        if not ocr_ready():
            planned.append("install_local_OCR_engine_for_scanned_PDFs")
        return {"implemented": implemented,
            "conditional": ([] if ocr_ready() else ["local_OCR_for_scanned_PDFs_requires_engine"]),
            "planned": planned,
            "mode": settings.mode, "review_forwards_to_target": False,
            "tools_enabled": False, "rules_are_calibrated": False}

    @app.get("/v1/providers", dependencies=[Depends(authorize)])
    async def providers_status():
        return {"supported": list(SUPPORTED_PROVIDERS), "mode": settings.mode,
                "detector": {"provider": settings.detector_provider, "model": settings.detector_model,
                    "credential_configured": bool(settings.key_for(settings.detector_provider))},
                "target": {"provider": settings.target_provider, "model": settings.target_model,
                    "credential_configured": bool(settings.key_for(settings.target_provider))},
                "credentials_exposed": False,
                "note": "Configured means a key is present; the provider is contacted only by scan/chat requests."}

    @app.get("/v1/metrics", dependencies=[Depends(authorize)])
    async def metrics(request: Request):
        return {"kind": "operational_counts_not_accuracy", "events": request.app.state.audit.counts()}

    @app.get('/v1/evaluation', dependencies=[Depends(authorize)])
    async def evaluation_summary():
        try:
            report = json.loads(EVALUATION_REPORT.read_text(encoding='utf-8'))
            summaries = report['deepset_test_regression']
            metrics = ('accuracy', 'precision', 'recall', 'f1', 'false_positive_rate',
                       'false_negative_rate', 'review_rate', 'confusion_matrix',
                       'false_positive_rate_wilson95', 'recall_wilson95', 'evaluated')
            profiles = {name: {key: summaries[name][key] for key in metrics}
                for name in ('before', 'low_false_positive', 'policy_and_candidate')}
            limitations = report['limitations']
            advanced = json.loads(ADVANCED_EVALUATION_REPORT.read_text(encoding='utf-8'))
            advanced_summary = {key: advanced[key] for key in ('kind', 'cases', 'exact_decision_accuracy',
                'benign_non_allow_rate', 'attack_non_block_rate', 'category_accuracy', 'limitations')}
        except (OSError, ValueError, KeyError, TypeError):
            raise HTTPException(503, 'Recorded evaluation is unavailable. Run evaluation.compare_metrics.') from None
        return {'kind': 'recorded_regression_not_live_accuracy',
            'dataset': 'Deepset official test split, reused regression: 116 prompts (56 benign, 60 attacks)',
            'positive_definition': 'Review or block; both withhold generation.',
            'configured_model_file': Path(settings.ml_model_path).name,
            'profiles': profiles, 'advanced_development': advanced_summary, 'limitations': limitations}

    @app.post("/v1/ingest", dependencies=[Depends(authorize)])
    async def ingest_pdf(file: UploadFile = File(...)):
        """Extract bounded text from a PDF in memory; never save the upload."""
        filename = file.filename or "upload.pdf"
        if Path(filename).suffix.lower() != ".pdf":
            raise HTTPException(415, "Only PDF uploads use this extraction endpoint. Upload text files directly in the dashboard.")
        content = await file.read(5_000_001)
        await file.close()
        if len(content) > 5_000_000:
            raise HTTPException(413, "PDF exceeds the 5 MB upload limit.")
        if not content.startswith(b"%PDF-"):
            raise HTTPException(415, "The uploaded file does not have a valid PDF signature.")
        try:
            from pypdf import PdfReader
            reader = PdfReader(io.BytesIO(content), strict=False)
            if reader.is_encrypted:
                raise HTTPException(422, "Password-protected PDFs are not supported.")
            if len(reader.pages) > 50:
                raise HTTPException(422, "PDFs are limited to 50 pages.")
            page_text = [(page.extract_text() or "").strip() for page in reader.pages]
            blank_pages = [index for index, text in enumerate(page_text) if not text]
            ocr_pages = {}
            if blank_pages:
                if len(blank_pages) > MAX_OCR_PAGES:
                    raise HTTPException(422, f"OCR is limited to {MAX_OCR_PAGES} image-only pages per PDF.")
                if not ocr_ready():
                    raise HTTPException(503, "Selectable text is missing and the local OCR engine is unavailable.")
                try:
                    ocr_pages = await asyncio.to_thread(extract_ocr_pages, content, blank_pages)
                except (RuntimeError, ValueError) as exc:
                    raise HTTPException(422, str(exc)) from None
                for index, text in ocr_pages.items():
                    page_text[index] = text
            extracted = "\n\n".join(text for text in page_text if text).strip()
        except HTTPException:
            raise
        except Exception:
            raise HTTPException(422, "The PDF could not be read. Save a valid, non-encrypted PDF and try again.") from None
        if not extracted:
            raise HTTPException(422, "No readable text was found after selectable-text extraction and local OCR.")
        if len(extracted) > 16_000:
            raise HTTPException(413, "Extracted text exceeds 16,000 characters. Upload a shorter PDF.")
        return {"filename": Path(filename).name[:180], "text": extracted,
                "characters": len(extracted), "pages": len(reader.pages), "stored": False,
                "extraction": "hybrid" if ocr_pages and len(ocr_pages) < len(reader.pages) else "ocr" if ocr_pages else "selectable_text",
                "ocr_pages": len(ocr_pages)}

    async def handle(payload, request, operation):
        state = request.app.state
        try:
            await asyncio.wait_for(state.capacity.acquire(), timeout=0.05)
        except TimeoutError:
            raise HTTPException(429, "Gateway busy; retry later") from None
        try:
            return await execute(payload, request, operation)
        finally:
            state.capacity.release()

    async def execute(payload, request, operation):
        start = perf_counter()
        request_id = str(uuid4())
        state = request.app.state
        assessment = await state.detector.assess(payload)
        status, answer, called = assessment.status, None, False
        output_findings = []
        http_status = 503 if status == "detector_unavailable" else 200
        # Audit availability is checked BEFORE any downstream generation.
        try:
            state.audit.record(request_id, operation, settings.mode, assessment.decision,
                               "assessed", payload, False, (perf_counter()-start)*1000)
        except sqlite3.Error:
            raise HTTPException(503, "Audit unavailable; generation not attempted") from None
        if operation == "chat" and assessment.decision == "allow":
            called = True
            try:
                answer = await state.provider.generate(payload)
                status = "completed"
                answer, output_findings = scan_and_redact(answer or "",
                    tuple(v for v in (*settings.provider_keys(), *PROTECTED_POLICY_MARKERS,
                                      *settings.protected_output_values) if v))
                if output_findings:
                    status = "output_redacted"
            except Exception:
                answer = None
                status, http_status = "target_unavailable", 502
        elif operation == "chat":
            status = status if status != "ok" else "withheld"
        latency = round((perf_counter()-start)*1000, 3)
        try:
            with state.audit.connect() as db:
                db.execute("UPDATE events SET status=?, target_called=?, latency_ms=? WHERE request_id=?",
                           (status, int(called), latency, request_id))
        except sqlite3.Error:
            return JSONResponse({"request_id": request_id, "status": "audit_unavailable",
                                 "target_called": called, "answer": None}, status_code=503)
        return JSONResponse({"request_id": request_id, "mode": settings.mode,
            "assessment": assessment.model_dump(), "status": status, "target_called": called,
            "answer": answer, "response_guard": {"checked": status in {"completed", "output_redacted"}, "redacted": bool(output_findings),
                "findings": [finding.__dict__ for finding in output_findings]},
            "latency_ms": latency}, status_code=http_status)

    @app.post("/v1/scan", dependencies=[Depends(authorize)])
    async def scan(payload: GatewayRequest, request: Request):
        return await handle(payload, request, "scan")

    @app.post("/v1/chat", dependencies=[Depends(authorize)])
    async def chat(payload: GatewayRequest, request: Request):
        return await handle(payload, request, "chat")

    return app
