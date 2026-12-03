# Sangeeta Sinha | VigilAI Solutions LLC
import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


@pytest.fixture(autouse=True)
def no_sie(monkeypatch):
    """Tests run with no SIE unless a test opts in."""
    for var in ("SIE_API_KEY", "SIE_URL", "PII_GUARD_SIE_CACHE", "PII_GUARD_ROOTS",
                "PII_GUARD_TOKEN"):
        monkeypatch.delenv(var, raising=False)


class FakeSIE(BaseHTTPRequestHandler):
    """Speaks the SIE HTTP shapes PII Guard uses. Scores are fixed so
    tests are deterministic."""
    seen = []

    def log_message(self, *args):
        pass

    def _send(self, code, data):
        raw = json.dumps(data).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        FakeSIE.seen.append(("GET", self.path, dict(self.headers), None))
        if self.path == "/v1/models":
            self._send(200, {"models": [{"name": n} for n in (
                "knowledgator/gliclass-base-v3.0", "knowledgator/opir-edge-v1.0",
                "intfloat/multilingual-e5-small", "jinaai/jina-reranker-v2-base-multilingual")]})
        else:
            self._send(404, {"detail": "nope"})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        FakeSIE.seen.append(("POST", self.path, dict(self.headers), body))
        if self.path.startswith("/v1/extract/"):
            labels = body["params"]["labels"]
            items = []
            for it in body["items"]:
                risky = any(w in it["text"] for w in ("push", "filter-repo", "rm ", "danger"))
                items.append({"classifications": [
                    {"label": l, "score": (0.9 if (risky and i < 2) else 0.1) if "agent" in it["text"]
                     else (0.6 if i == 0 else 0.2)} for i, l in enumerate(labels)]})
            self._send(200, {"items": items, "usage": {"input_tokens": 7 * len(items)}})
        elif self.path.startswith("/v1/encode/"):
            items = [{"dense": {"values": [1.0, float(len(it["text"]) % 3), 0.5]}}
                     for it in body["items"]]
            self._send(200, {"items": items, "usage": {"input_tokens": 3 * len(items)}})
        elif self.path.startswith("/v1/score/"):
            self._send(200, {"scores": [{"item_id": "item-%d" % i, "score": 1.0 / (i + 1)}
                                        for i in range(len(body["items"]))]})
        else:
            self._send(404, {"detail": "nope"})


@pytest.fixture
def fake_sie(monkeypatch):
    FakeSIE.seen = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), FakeSIE)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setenv("SIE_URL", "http://127.0.0.1:%d" % server.server_address[1])
    yield FakeSIE
    server.shutdown()


def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo)] + list(args), check=True,
                          capture_output=True, text=True).stdout.strip()


@pytest.fixture
def git_repo(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    git(repo, "config", "user.name", "Test")
    git(repo, "config", "user.email", "test@example.invalid")
    return repo
