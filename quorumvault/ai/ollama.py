"""A small client for Ollama that refuses to send text to another computer."""

import json
import os
from typing import Iterator
from urllib.parse import urlsplit

import httpx

from .. import VaultError

CONTEXT = 8192  # tokens. Ollama's own default can silently cut off our passages.


class Ollama:
    def __init__(self, url: str | None = None):
        url = url or os.environ.get("QUORUMVAULT_OLLAMA", "http://127.0.0.1:11434")
        if urlsplit(url).hostname not in ("127.0.0.1", "localhost", "::1"):
            raise VaultError("QUORUMVAULT_OLLAMA must be on this computer (127.0.0.1). "
                             "Vault text is never sent anywhere else.")
        # trust_env=False: a proxy from the environment would see every document.
        self._http = httpx.Client(base_url=url, trust_env=False,
                                  timeout=httpx.Timeout(10, read=600))

    def _post(self, path: str, body: dict) -> dict:
        try:
            reply = self._http.post(path, json=body)
        except httpx.HTTPError as e:
            raise VaultError(f"Ollama did not answer: {e}") from None
        self._check(reply)
        return reply.json()

    @staticmethod
    def _check(reply: httpx.Response) -> None:
        if not reply.is_success:
            try:
                reason = json.loads(reply.read())["error"]
            except (ValueError, KeyError, TypeError):
                reason = f"HTTP {reply.status_code}"
            raise VaultError(f"Ollama reported an error: {reason}")

    def models(self) -> dict[str, list[str]]:
        """Installed models by use. Cloud models run on ollama.com, so they are kept apart."""
        try:
            reply = self._http.get("/api/tags")
            self._check(reply)
            listed = reply.json()["models"]
        except httpx.HTTPError:
            raise VaultError("Ollama is not running. Start the Ollama app and try again.") from None
        result: dict[str, list[str]] = {"chat": [], "embed": [], "cloud": []}
        for model in listed:
            name = model["name"]
            if (model.get("remote_host") or model.get("remote_model")
                    or name.partition(":")[2].endswith("cloud")):
                result["cloud"].append(name)
                continue
            can = self._post("/api/show", {"model": name}).get("capabilities") or []
            is_embed = "embedding" in can if can else "embed" in name
            result["embed" if is_embed else "chat"].append(name)
        return result

    def require_local(self, name: str, use: str) -> None:
        models = self.models()
        if name in models["cloud"]:
            raise VaultError(f"{name} runs in the cloud. Vault text must stay on this computer.")
        if name not in models[use]:
            raise VaultError(f"The {use} model {name} is not installed. Run: ollama pull {name}")

    def embed(self, model: str, texts: list[str]) -> list[list[float]]:
        vectors = self._post("/api/embed", {"model": model, "input": texts})["embeddings"]
        if len(vectors) != len(texts):
            raise VaultError("Ollama returned the wrong number of embeddings.")
        return [[float(x) for x in v] for v in vectors]

    def chat(self, model: str, messages: list[dict]) -> Iterator[str]:
        body = {"model": model, "messages": messages, "stream": True,
                "options": {"temperature": 0, "seed": 1, "num_ctx": CONTEXT, "num_predict": 1500}}
        try:
            with self._http.stream("POST", "/api/chat", json=body) as reply:
                self._check(reply)
                for line in reply.iter_lines():
                    part = json.loads(line)
                    if "error" in part:
                        raise VaultError(f"Ollama reported an error: {part['error']}")
                    yield part.get("message", {}).get("content", "")
        except httpx.HTTPError as e:
            raise VaultError(f"Ollama stopped answering: {e}") from None

    def unload(self, model: str) -> None:
        """Ollama keeps the last prompt in memory. Unloading the model removes it."""
        try:
            self._http.post("/api/generate", json={"model": model, "keep_alive": 0})
        except httpx.HTTPError:
            pass  # it is not running, so nothing is loaded
