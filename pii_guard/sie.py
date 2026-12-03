# Sangeeta Sinha | VigilAI Solutions LLC
"""One client for the Superlinked Inference Engine (SIE).

Where it connects, in order:

1. SIE Serverless, when SIE_API_KEY is set in the environment (and is
   not the placeholder). Base URL: SIE_API_BASE, default
   https://api.superlinked.com.
2. A self-hosted SIE server (the open-source sie-server), when SIE_URL
   is set, e.g. http://127.0.0.1:8080. No key is needed.
3. Neither: SIE is not configured. Every call raises SIEUnavailable,
   and the caller must fall back to the rules and say so. Nothing is
   ever faked.

The key is read from the environment only. It is never written to a
file, a log, a cache key or a report.

Only masked text is ever sent: callers replace every identity number
with its kind (for example <AADHAAR>) before a call.

Endpoints used (same HTTP shape on Serverless and self-hosted):
POST /v1/extract/{model}  zero-shot classification (labels)
POST /v1/encode/{model}   dense embeddings
POST /v1/score/{model}    reranking
GET  /v1/models           which models are served
"""

import hashlib
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request

KEY_PLACEHOLDER = "YOUR_SIE_API_KEY_HERE"
SERVERLESS_BASE = "https://api.superlinked.com"

# Model per job. Override any of them with SIE_CLASSIFY_MODEL,
# SIE_GUARD_MODEL, SIE_EMBED_MODEL, SIE_RERANK_MODEL.
DEFAULT_MODELS = {
    "serverless": {
        "classify": "knowledgator/gliclass-instruct-large-v1.0",
        "guard": "knowledgator/gliclass-instruct-large-v1.0",
        "embed": "BAAI/bge-m3",
        "rerank": "Qwen/Qwen3-Reranker-0.6B",
    },
    "self-hosted": {
        "classify": "knowledgator/gliclass-base-v3.0",
        "guard": "knowledgator/opir-edge-v1.0",
        "embed": "intfloat/multilingual-e5-small",
        "rerank": "jinaai/jina-reranker-v2-base-multilingual",
    },
}


class SIEUnavailable(Exception):
    """SIE cannot be used right now: not configured, unreachable,
    refused the key, or returned something unexpected."""


def _key():
    key = os.environ.get("SIE_API_KEY", "").strip()
    if not key or key == KEY_PLACEHOLDER:
        return ""
    return key


def config():
    """Where SIE would be reached, without revealing any key."""
    if _key():
        mode = "serverless"
        base = os.environ.get("SIE_API_BASE", SERVERLESS_BASE).rstrip("/")
    elif os.environ.get("SIE_URL", "").strip():
        mode = "self-hosted"
        base = os.environ["SIE_URL"].strip().rstrip("/")
    else:
        return {"mode": "none", "base": "", "models": {},
                "note": "SIE is not configured: set SIE_API_KEY (Serverless) "
                        "or SIE_URL (self-hosted). Running on rules only."}
    models = dict(DEFAULT_MODELS[mode])
    for job in models:
        override = os.environ.get("SIE_%s_MODEL" % job.upper(), "").strip()
        if override:
            models[job] = override
    return {"mode": mode, "base": base, "models": models, "note": ""}


class SIEClient:
    def __init__(self, cache_dir=None, timeout=120, retries=40):
        self.cfg = config()
        self.cache_dir = cache_dir or os.environ.get("PII_GUARD_SIE_CACHE", "")
        self.timeout = timeout
        self.retries = retries
        self.calls = []          # one record per call: job, model, source, ms, tokens

    # -- plumbing ---------------------------------------------------
    @property
    def available(self):
        return self.cfg["mode"] != "none"

    @property
    def mode(self):
        return self.cfg["mode"]

    def model(self, job):
        return self.cfg["models"].get(job, "")

    def _cache_path(self, path, body):
        if not self.cache_dir:
            return None
        digest = hashlib.sha256(json.dumps(
            [self.cfg["mode"], self.cfg["base"], path, body],
            sort_keys=True).encode()).hexdigest()[:32]
        return os.path.join(self.cache_dir, digest + ".json")

    def _request(self, method, path, body=None, job=""):
        if not self.available:
            raise SIEUnavailable(self.cfg["note"])
        cache = self._cache_path(path, body) if method == "POST" else None
        start = time.time()
        if cache and os.path.exists(cache):
            try:
                with open(cache) as handle:
                    data = json.load(handle)
            except ValueError:
                data = None            # half-written file from an interrupted run
            if data is not None:
                self.calls.append({"job": job, "path": path, "source": "cache",
                                   "ms": 0, "tokens": _tokens(data)})
                return data
        url = self.cfg["base"] + path
        headers = {"Accept": "application/json"}
        payload = None
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        key = _key()
        if key and self.cfg["mode"] == "serverless":
            headers["Authorization"] = "Bearer " + key
        for attempt in range(self.retries):
            req = urllib.request.Request(url, data=payload, headers=headers,
                                         method=method)
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    data = json.load(resp)
                break
            except urllib.error.HTTPError as exc:
                text = exc.read().decode("utf-8", "replace")[:300]
                if exc.code in (503, 429) or "MODEL_LOADING" in text:
                    time.sleep(min(5, 1 + attempt))
                    continue
                if exc.code in (401, 403):
                    raise SIEUnavailable("SIE refused the key (HTTP %d). Check "
                                         "SIE_API_KEY." % exc.code) from None
                raise SIEUnavailable("SIE returned HTTP %d: %s"
                                     % (exc.code, text)) from None
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                raise SIEUnavailable("could not reach SIE at %s (%s)"
                                     % (self.cfg["base"], type(exc).__name__)) from None
        else:
            raise SIEUnavailable("SIE model still loading after retries: " + path)
        self.calls.append({"job": job, "path": path, "source": "live",
                           "ms": int((time.time() - start) * 1000),
                           "tokens": _tokens(data)})
        if cache:
            os.makedirs(self.cache_dir, exist_ok=True)
            with open(cache + ".tmp", "w") as handle:
                json.dump(data, handle)
            os.replace(cache + ".tmp", cache)
        return data

    # -- jobs -------------------------------------------------------
    def list_models(self):
        data = self._request("GET", "/v1/models", job="models")
        return [m.get("name") for m in data.get("models", [])]

    def classify(self, texts, labels, job="classify", batch=16):
        """Zero-shot scores. Returns one {label: score} dict per text."""
        model = self.model(job)
        out = []
        for i in range(0, len(texts), batch):
            chunk = texts[i:i + batch]
            body = {"items": [{"text": t} for t in chunk],
                    "params": {"labels": list(labels),
                               "options": {"overflow_policy": "truncate_text"}}}
            data = self._request("POST", "/v1/extract/" + _q(model), body, job)
            try:
                for item in data["items"]:
                    scores = {c["label"]: float(c["score"])
                              for c in item.get("classifications", [])}
                    out.append({lab: scores.get(lab, 0.0) for lab in labels})
            except (KeyError, TypeError) as exc:
                raise SIEUnavailable("unexpected classify reply shape") from exc
        return out

    def embed(self, texts, batch=32):
        model = self.model("embed")
        out = []
        for i in range(0, len(texts), batch):
            chunk = texts[i:i + batch]
            body = {"items": [{"text": t} for t in chunk],
                    "params": {"output_types": ["dense"]}}
            data = self._request("POST", "/v1/encode/" + _q(model), body, "embed")
            try:
                out.extend(item["dense"]["values"] for item in data["items"])
            except (KeyError, TypeError) as exc:
                raise SIEUnavailable("unexpected embed reply shape") from exc
        return out

    def rerank(self, query, docs):
        """Relevance score per doc, in the order given."""
        model = self.model("rerank")
        body = {"query": {"text": query}, "items": [{"text": d} for d in docs]}
        data = self._request("POST", "/v1/score/" + _q(model), body, "rerank")
        try:
            by_id = {s["item_id"]: float(s["score"]) for s in data["scores"]}
        except (KeyError, TypeError) as exc:
            raise SIEUnavailable("unexpected rerank reply shape") from exc
        return [by_id.get("item-%d" % i, 0.0) for i in range(len(docs))]

    def usage(self):
        live = [c for c in self.calls if c["source"] == "live"]
        return {"mode": self.mode, "models": self.cfg["models"],
                "calls_live": len(live),
                "calls_cached": len(self.calls) - len(live),
                "input_tokens": sum(c["tokens"] for c in self.calls),
                "ms_live": sum(c["ms"] for c in live)}


def _q(model):
    return urllib.parse.quote(model, safe="")


def _tokens(data):
    try:
        return int((data.get("usage") or {}).get("input_tokens", 0))
    except (AttributeError, TypeError, ValueError):
        return 0


def describe():
    """One human line about the SIE backend, for every report."""
    cfg = config()
    if cfg["mode"] == "none":
        return "SIE: not configured (no SIE_API_KEY or SIE_URL). Rules-only fallback; no SIE numbers."
    if cfg["mode"] == "serverless":
        return "SIE: Serverless at %s (key from SIE_API_KEY)" % cfg["base"]
    return "SIE: self-hosted server at %s" % cfg["base"]
