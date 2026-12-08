"""Local, bounded OCR for PDF pages with no selectable text."""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from functools import lru_cache
from pathlib import Path

MAX_OCR_PAGES = 10
OCR_TIMEOUT_SECONDS = 20


@lru_cache(maxsize=1)
def tesseract_path() -> str | None:
    configured = os.getenv("TESSERACT_CMD", "").strip()
    candidates = [configured, shutil.which("tesseract"),
        r"C:\Program Files\Tesseract-OCR\tesseract.exe",
        r"C:\Program Files (x86)\Tesseract-OCR\tesseract.exe"]
    return next((str(Path(path)) for path in candidates if path and Path(path).is_file()), None)


def ocr_ready() -> bool:
    try:
        import pypdfium2  # noqa: F401
        from PIL import Image  # noqa: F401
    except ImportError:
        return False
    return tesseract_path() is not None


def extract_ocr_pages(content: bytes, page_indices: list[int]) -> dict[int, str]:
    if not page_indices:
        return {}
    if len(page_indices) > MAX_OCR_PAGES:
        raise ValueError(f"OCR is limited to {MAX_OCR_PAGES} image-only pages per PDF.")
    executable = tesseract_path()
    if not executable:
        raise RuntimeError("Local OCR engine is unavailable.")
    import pypdfium2 as pdfium

    document = pdfium.PdfDocument(content)
    output: dict[int, str] = {}
    try:
        with tempfile.TemporaryDirectory(prefix="llm-security-ocr-") as folder:
            for index in page_indices:
                page = document[index]
                try:
                    bitmap = page.render(scale=2.5)
                    image_path = Path(folder) / f"page-{index + 1}.png"
                    bitmap.to_pil().convert("RGB").save(image_path, "PNG")
                finally:
                    page.close()
                flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
                try:
                    result = subprocess.run([executable, str(image_path), "stdout", "--dpi", "180", "-l", "eng"],
                        capture_output=True, timeout=OCR_TIMEOUT_SECONDS, check=False,
                        creationflags=flags)
                except subprocess.TimeoutExpired as exc:
                    raise RuntimeError(f"OCR timed out on page {index + 1}.") from exc
                if result.returncode != 0:
                    raise RuntimeError(f"OCR failed on page {index + 1}.")
                output[index] = result.stdout.decode("utf-8", errors="replace").strip()
    finally:
        document.close()
    return output
