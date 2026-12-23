"""Find passages by words (BM25) and by meaning (embeddings), and join both lists.

Words find names, numbers and codes. Meaning finds "how much do I pay every
month" when the document says "rent". Reciprocal rank fusion needs no tuning
between the two kinds of scores.
"""

import math
import unicodedata
from collections import Counter

K1, B = 1.5, 0.75


def words(text: str) -> list[str]:
    """Letters, digits and combining marks. Without the marks Tamil words break apart."""
    text = unicodedata.normalize("NFC", text).casefold()
    clean = "".join(c if unicodedata.category(c)[0] in "LNM" else " " for c in text)
    result = []
    for word in clean.split():
        if word.isascii():
            # The simplest stemming: "premiums" and "premium" are one word.
            result.append(word[:-1] if len(word) > 3 and word.endswith("s") and word[-2] != "s" else word)
        else:
            result.append(word)
            if len(word) > 5:
                result.append(word[:5] + "*")  # Tamil puts endings on words: வாடகை, வாடகையை
    return result


class WordIndex:
    def __init__(self, texts: list[str]):
        self.counts = [Counter(words(t)) for t in texts]
        self.lengths = [sum(c.values()) for c in self.counts]
        self.average = sum(self.lengths) / len(texts) if texts else 0
        found_in = Counter(w for c in self.counts for w in c)
        self.weight = {w: math.log(1 + (len(texts) - n + 0.5) / (n + 0.5)) for w, n in found_in.items()}

    def rank(self, question: str) -> list[int]:
        scores = {}
        for word in set(words(question)) & self.weight.keys():
            for i, counts in enumerate(self.counts):
                if n := counts[word]:
                    length = 1 - B + B * self.lengths[i] / self.average
                    scores[i] = scores.get(i, 0) + self.weight[word] * n * (K1 + 1) / (n + K1 * length)
        return sorted(scores, key=lambda i: (-scores[i], i))


def unit(vector: list[float]) -> list[float]:
    size = math.sqrt(sum(x * x for x in vector)) or 1.0
    return [x / size for x in vector]


def rank_by_meaning(question: list[float], vectors: list[list[float]]) -> list[int]:
    """All vectors must have length 1, so the dot product is the cosine."""
    question = unit(question)
    scores = [sum(map(float.__mul__, question, v)) for v in vectors]
    return sorted(range(len(vectors)), key=lambda i: -scores[i])


def fuse(*rankings: list[int]) -> list[int]:
    scores: dict[int, float] = {}
    for ranking in rankings:
        for place, i in enumerate(ranking[:50]):
            scores[i] = scores.get(i, 0) + 1 / (60 + place)
    return sorted(scores, key=lambda i: (-scores[i], i))
