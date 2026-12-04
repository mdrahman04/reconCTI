"""Optional text recognition for images and scanned PDFs.

Leaks are often posted as screenshots (ID cards, bank statements, chat logs) or as
scanned documents, which plain HTML/PDF text extraction cannot see. This module
reads them with RapidOCR (Apache-2.0, pure pip install, runs on CPU on Linux,
macOS and Windows):

    pip install "reconcti[ocr]"      # rapidocr_onnxruntime + pypdfium2

If RapidOCR is missing it falls back to Tesseract via pytesseract when both are
installed, and otherwise does nothing (the scan carries on without OCR).
"""
from __future__ import annotations

import io
import threading
from typing import List, Optional

_engine = None
_kind: Optional[str] = None
_lock = threading.Lock()
_tried = False


def available() -> Optional[str]:
    """Return the OCR backend name ('rapidocr' or 'tesseract') or None."""
    global _engine, _kind, _tried
    with _lock:
        if _tried:
            return _kind
        _tried = True
        try:
            from rapidocr_onnxruntime import RapidOCR  # type: ignore
            _engine = RapidOCR()
            _kind = "rapidocr"
            return _kind
        except Exception:
            pass
        try:
            import pytesseract  # type: ignore
            pytesseract.get_tesseract_version()
            _engine = pytesseract
            _kind = "tesseract"
        except Exception:
            _kind = None
        return _kind


def image_text(data: bytes, min_score: float = 0.6) -> str:
    """Text found in one image (PNG/JPEG/WebP/GIF/BMP bytes). Empty string if none or no backend."""
    kind = available()
    if not kind or not data:
        return ""
    try:
        if kind == "rapidocr":
            with _lock:  # the ONNX session is not guaranteed thread-safe
                res, _ = _engine(data)
            return "\n".join(r[1] for r in (res or []) if len(r) > 2 and float(r[2]) >= min_score)
        from PIL import Image  # type: ignore
        return _engine.image_to_string(Image.open(io.BytesIO(data)))
    except Exception:
        return ""


def pdf_page_images(pdf: bytes, max_pages: int = 10, scale: float = 2.0) -> List[bytes]:
    """Render PDF pages to PNG bytes (for scanned PDFs with no text layer). Needs pypdfium2."""
    try:
        import pypdfium2 as pdfium  # type: ignore
    except ImportError:
        return []
    out: List[bytes] = []
    try:
        doc = pdfium.PdfDocument(pdf)
        for i in range(min(len(doc), max_pages)):
            img = doc[i].render(scale=scale).to_pil()
            b = io.BytesIO()
            img.save(b, "PNG")
            out.append(b.getvalue())
    except Exception:
        return out
    return out


def pdf_text(pdf: bytes, max_pages: int = 10) -> str:
    if not available():
        return ""
    return "\n".join(t for t in (image_text(p) for p in pdf_page_images(pdf, max_pages)) if t)
