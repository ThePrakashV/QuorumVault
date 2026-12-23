"""Turn files into short passages that remember where they came from."""

import io
import logging
import re
import zipfile
from dataclasses import dataclass
from xml.etree import ElementTree

from pypdf import PdfReader

TEXT_TYPES = (".txt", ".md", ".csv", ".json", ".log", ".html", ".xml", ".yaml", ".yml", ".ini")
MAX_TEXT = 5_000_000   # characters from one file
SIZE, OVERLAP = 900, 150
WORD = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"

logging.getLogger("pypdf").setLevel(logging.ERROR)


class Unreadable(Exception):
    """The reason why a file can't be searched, for people to read."""


@dataclass(frozen=True)
class Passage:
    file: str
    page: int | None
    text: str


def _pdf(data: bytes) -> list[tuple[int | None, str]]:
    reader = PdfReader(io.BytesIO(data))
    if reader.is_encrypted and not reader.decrypt(""):
        raise Unreadable("the PDF has its own password")
    return [(n, page.extract_text() or "") for n, page in enumerate(reader.pages, 1)]


def _docx(data: bytes) -> str:
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        if z.getinfo("word/document.xml").file_size > 50_000_000:
            raise Unreadable("the document is too large")
        root = ElementTree.fromstring(z.read("word/document.xml"))
    return "\n\n".join("".join(t.text or "" for t in p.iter(WORD + "t"))
                       for p in root.iter(WORD + "p"))


def _plain(data: bytes) -> str:
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="replace")
    if b"\0" in data[:4096]:
        raise Unreadable("this is not a text file")
    return data.decode("utf-8-sig", errors="replace")


def extract(name: str, data: bytes) -> list[tuple[int | None, str]]:
    """Return [(page number or None, text)], or raise Unreadable."""
    kind = name.lower()
    try:
        if kind.endswith(".pdf"):
            pages = _pdf(data)
        elif kind.endswith(".docx"):
            pages = [(None, _docx(data))]
        elif kind.endswith(TEXT_TYPES):
            pages = [(None, _plain(data))]
        else:
            raise Unreadable("this file type can't be searched")
    except Unreadable:
        raise
    except Exception:  # damaged files make the parsers fail in many ways
        raise Unreadable("the file is damaged") from None
    if not any(text.strip() for _, text in pages):
        raise Unreadable("no text was found; it may be a scan or a photo")
    if sum(len(text) for _, text in pages) > MAX_TEXT:
        raise Unreadable("the file has too much text")
    return pages


def split(text: str) -> list[str]:
    """Cut at paragraphs, then sentences, then anywhere. Neighbours overlap a little."""
    pieces = []
    for paragraph in re.split(r"\n\s*\n", text):
        paragraph = re.sub(r"[ \t]+", " ", paragraph).strip()
        for sentence in [paragraph] if len(paragraph) <= SIZE else re.split(r"(?<=[.!?।])\s+|\n", paragraph):
            pieces += [sentence[i:i + SIZE] for i in range(0, len(sentence), SIZE)]
    result, current = [], ""
    for piece in pieces:
        if current and len(current) + len(piece) + 1 > SIZE:
            result.append(current)
            tail = current[-OVERLAP:]
            current = tail[tail.find(" ") + 1:] if len(piece) + OVERLAP <= SIZE else ""
        current = f"{current}\n{piece}".strip()
    return result + [current] if current else result


def passages(name: str, data: bytes) -> list[Passage]:
    return [Passage(name, page, part) for page, text in extract(name, data) for part in split(text)]
