"""Measure the search and the answers with questions whose answers are known.

The question file is JSON: {"folder": "home", "questions": [
  {"question": "...", "file": "lease.txt", "answer": ["18,500", "18500"]},
  {"question": "...", "file": null}]}      <- null: the documents don't say
"""

import json
from pathlib import Path

from .assistant import TOP, Library, ask
from .ollama import Ollama


def _score_search(library: Library, questions: list[dict]) -> dict:
    ranks = []
    for q in questions:
        found = library.search(q["question"])
        good = [n for n, p in enumerate(found, 1)
                if p.file == q["file"] and any(a.casefold() in p.text.casefold() for a in q["answer"])]
        ranks.append(good[0] if good else None)
        q["rank"] = ranks[-1]
    hits = [r for r in ranks if r]
    return {"found first": sum(r == 1 for r in hits) / len(ranks),
            f"found in top {TOP}": len(hits) / len(ranks),
            "mean reciprocal rank": sum(1 / r for r in hits) / len(ranks)}


def evaluate(path: Path, embed_model: str | None, model: str | None, show=print) -> dict:
    data = json.loads(path.read_text(encoding="utf-8"))
    folder = path.parent / data["folder"]
    files = {p.name: p.read_bytes() for p in sorted(folder.iterdir()) if p.is_file()}
    ollama = Ollama() if embed_model or model else None
    for name, use in ((embed_model, "embed"), (model, "chat")):
        if name:
            ollama.require_local(name, use)
    library = Library(files, ollama, embed_model)
    known = [q for q in data["questions"] if q["file"]]
    unknown = [q for q in data["questions"] if not q["file"]]
    scores = _score_search(library, known)
    show(f"{len(library.passages)} passages in {len(files)} files, {len(data['questions'])} questions")
    if len(library.passages) < 10 * TOP:
        show(f"  A small collection: 'found in top {TOP}' is easy here. Look at 'found first'.")
    for q in known:
        if q["rank"] != 1:
            show(f"  search: rank {q['rank'] or 'none'} for: {q['question']}")
    if model:
        right = refused = flagged = 0
        for q in data["questions"]:
            events = list(ask(library, ollama, model, q["question"]))
            text, end = "".join(e.get("text", "") for e in events), events[-1]
            if q["file"]:
                good = end["found"] and any(a.casefold() in text.casefold() for a in q["answer"])
                right += good
            else:
                good = not end["found"]
                refused += good
            flagged += bool(end["warnings"])
            if not good:
                show(f"  answer: {q['question']}\n    got: {' '.join(text.split())[:200]}")
        scores |= {"right answers": right / len(known),
                   "says so when the answer is missing": refused / len(unknown),
                   "answers with a warning": flagged / len(data["questions"])}
    for name, value in scores.items():
        show(f"{name:<36}{value:.2f}")
    return scores
