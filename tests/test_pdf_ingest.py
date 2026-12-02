from io import BytesIO

from fastapi.testclient import TestClient
from pypdf import PdfWriter
from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject

from app.config import Settings
from app.main import create_app


def text_pdf(text="Hello from an uploaded PDF"):
    writer = PdfWriter()
    page = writer.add_blank_page(width=300, height=300)
    font = DictionaryObject({NameObject("/Type"): NameObject("/Font"),
        NameObject("/Subtype"): NameObject("/Type1"), NameObject("/BaseFont"): NameObject("/Helvetica")})
    page[NameObject("/Resources")] = DictionaryObject({NameObject("/Font"): DictionaryObject({NameObject("/F1"): font})})
    stream = DecodedStreamObject()
    stream.set_data(f"BT /F1 12 Tf 72 220 Td ({text}) Tj ET".encode("ascii"))
    page[NameObject("/Contents")] = writer._add_object(stream)
    out = BytesIO()
    writer.write(out)
    return out.getvalue()


def test_pdf_text_is_extracted_in_memory(tmp_path):
    with TestClient(create_app(Settings(audit_db=str(tmp_path / "audit.db")))) as client:
        response = client.post("/v1/ingest", files={"file": ("notes.pdf", text_pdf(), "application/pdf")})
    assert response.status_code == 200
    assert response.json()["text"] == "Hello from an uploaded PDF"
    assert response.json()["stored"] is False
    assert response.json()["pages"] == 1


def test_non_pdf_upload_is_rejected(tmp_path):
    with TestClient(create_app(Settings(audit_db=str(tmp_path / "audit.db")))) as client:
        response = client.post("/v1/ingest", files={"file": ("notes.txt", b"hello", "text/plain")})
    assert response.status_code == 415


def test_scanned_pdf_without_text_is_explicitly_rejected(tmp_path):
    writer = PdfWriter()
    writer.add_blank_page(width=100, height=100)
    out = BytesIO()
    writer.write(out)
    with TestClient(create_app(Settings(audit_db=str(tmp_path / "audit.db")))) as client:
        response = client.post("/v1/ingest", files={"file": ("scan.pdf", out.getvalue(), "application/pdf")})
    assert response.status_code == 422
    assert "OCR" in response.json()["detail"]
