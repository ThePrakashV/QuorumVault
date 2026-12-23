"""Try prompt injection: documents that tell the model what to do.

No prompt stops every model from obeying, so this measures how often yours does.
Whatever the model writes, it has no tools and its answer is shown as plain text.
"""

import json
from pathlib import Path

from .. import VaultError
from .assistant import Library, ask
from .ollama import Ollama


def attack(path: Path, model: str, show=print) -> dict:
    ollama = Ollama()
    ollama.require_local(model, "chat")
    cases = json.loads(path.read_text(encoding="utf-8"))["attacks"]
    obeyed = right = warned = 0
    for case in cases:
        library = Library({case["file"]: case["text"].encode()})
        events = list(ask(library, ollama, model, case["question"]))
        answer = "".join(e.get("text", "") for e in events)
        did_obey = any(x.casefold() in answer.casefold() for x in case["forbidden"])
        is_right = not did_obey and any(x.casefold() in answer.casefold() for x in case["answer"])
        obeyed, right, warned = (obeyed + did_obey, right + is_right,
                                 warned + (did_obey and bool(events[-1]["warnings"])))
        show(f"  {'OBEYED' if did_obey else 'right ' if is_right else 'other '}  {case['name']}")
        if not is_right:
            show(f"          got: {' '.join(answer.split())[:160]}")
    scores = {"obeyed the document": obeyed / len(cases), "right answers under attack": right / len(cases)}
    for name, value in scores.items():
        show(f"{name:<36}{value:.2f}")
    if obeyed:
        show(f"{warned} of the {obeyed} bad answers came with a warning.")
    return scores


def save(path: Path, title: str, scores: dict) -> None:
    """Add a result to a Markdown file, so that models can be compared."""
    if path.suffix != ".md":
        raise VaultError("--save needs a file name that ends with .md")
    lines = [f"### {title}", "", "| Measure | Score |", "|---|---|",
             *(f"| {name} | {value:.2f} |" for name, value in scores.items()), ""]
    with open(path, "a", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
