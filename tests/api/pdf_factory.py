"""Builds small, harmless PDF fixtures. Nothing here contains executable content or real exploit code."""

from io import BytesIO

from pypdf import PdfWriter
from pypdf.generic import DictionaryObject, NameObject, TextStringObject


def build_pdf(kind: str = "benign", marker: str = "a") -> bytes:
    writer = PdfWriter()
    writer.add_blank_page(width=300, height=300)
    writer.add_metadata({"/Title": f"fixture {marker}"})
    if kind in ("javascript", "launch"):
        action = DictionaryObject({NameObject("/S"): NameObject("/JavaScript" if kind == "javascript" else "/Launch")})
        if kind == "javascript":
            action[NameObject("/JS")] = TextStringObject("inert-fixture-marker")
        writer._root_object[NameObject("/OpenAction")] = writer._add_object(action)
    elif kind == "attachment":
        writer.add_attachment("harmless.txt", b"safe attachment marker")
    elif kind == "encrypted":
        writer.encrypt("training-password")
    buffer = BytesIO()
    writer.write(buffer)
    return buffer.getvalue()
