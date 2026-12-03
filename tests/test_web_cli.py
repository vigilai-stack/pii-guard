# Sangeeta Sinha | VigilAI Solutions LLC
import json

import pytest
from fastapi.testclient import TestClient

from pii_guard import cli, synth
from pii_guard.web import app
from conftest import git

AAD = synth.aadhaar(synth.rng(51))
LEAK = 'public class A {\n  String customerAadhaar = "%s";\n}\n' % AAD


@pytest.fixture
def client():
    return TestClient(app)


def test_status_without_sie(client):
    s = client.get("/api/status").json()
    assert s["sie_mode"] == "none" and "no SIE numbers" in s["sie"]


def test_scan_text_masked(client):
    r = client.post("/api/scan", json={"text": LEAK, "filename": "A.java"})
    assert r.status_code == 200
    body = r.json()
    assert body["findings"][0]["label"] == "real_leak"
    assert AAD not in r.text and "XXXX-XXXX-" + AAD[-4:] in r.text
    assert "29(4)" in body["findings"][0]["law"]


def test_scan_path_needs_roots(client, tmp_path, monkeypatch):
    (tmp_path / "A.java").write_text(LEAK)
    assert client.post("/api/scan", json={"path": str(tmp_path)}).status_code == 403
    monkeypatch.setenv("PII_GUARD_ROOTS", str(tmp_path))
    r = client.post("/api/scan", json={"path": str(tmp_path)})
    assert r.status_code == 200 and len(r.json()["findings"]) == 1
    assert client.post("/api/scan", json={"path": str(tmp_path) + "/../"}).status_code == 403


def test_scan_bad_requests(client):
    assert client.post("/api/scan", json={}).status_code == 400
    assert client.post("/api/scan", json={"text": "x", "mode": "magic"}).status_code == 400
    assert client.post("/api/scan", json={"text": "x", "mode": "sie"}).status_code == 503


def test_token(client, monkeypatch):
    monkeypatch.setenv("PII_GUARD_TOKEN", "t0k")
    assert client.get("/api/status").status_code == 401
    assert client.get("/api/status", headers={"Authorization": "Bearer t0k"}).status_code == 200


def test_guard_endpoint_and_log(client, tmp_path, monkeypatch):
    monkeypatch.setenv("PII_GUARD_LOG", str(tmp_path / "log.jsonl"))
    v = client.post("/api/guard", json={"command": "git push --force origin main"}).json()
    assert v["verdict"] == "blocked"
    entries = client.get("/api/log").json()["entries"]
    assert entries[-1]["status"] == "blocked"


def test_index_page(client):
    r = client.get("/")
    assert r.status_code == 200 and "PII Guard" in r.text


def test_cli_scan_exit_codes(tmp_path, capsys):
    (tmp_path / "A.java").write_text(LEAK)
    assert cli.main(["scan", str(tmp_path), "--json"]) == 1
    out = json.loads(capsys.readouterr().out)
    assert out["findings"][0]["label"] == "real_leak" and AAD not in json.dumps(out)
    assert cli.main(["scan", str(tmp_path), "--fail-on", "none"]) == 0
    assert cli.main(["scan", str(tmp_path), "--exclude", "*.java"]) == 0


def test_cli_report_has_law_and_no_value(tmp_path):
    (tmp_path / "A.java").write_text(LEAK)
    cli.main(["scan", str(tmp_path), "--report", str(tmp_path / "r.md")])
    text = (tmp_path / "r.md").read_text()
    assert AAD not in text and "Aadhaar" in text and "not legal advice" in text


def test_cli_staged_precommit(git_repo):
    (git_repo / "ok.txt").write_text("hi\n")
    git(git_repo, "add", ".")
    git(git_repo, "commit", "-q", "-m", "init")
    (git_repo / "A.java").write_text(LEAK)
    assert cli.main(["scan", str(git_repo), "--staged"]) == 0      # not staged yet
    git(git_repo, "add", "A.java")
    assert cli.main(["scan", str(git_repo), "--staged"]) == 1


def test_cli_guard_check(tmp_path):
    log = str(tmp_path / "l.jsonl")
    assert cli.main(["guard-check", "git push -f origin main", "--log", log]) == 1
    assert cli.main(["guard-check", "git -C . status", "--log", log]) == 0


def test_cli_sie_status_without_sie():
    assert cli.main(["sie-status"]) == 1


def test_cli_sie_status_with_fake(fake_sie):
    assert cli.main(["sie-status"]) == 0


def test_cli_fix_end_to_end(git_repo, tmp_path):
    (git_repo / "A.java").write_text(LEAK)
    git(git_repo, "add", ".")
    git(git_repo, "commit", "-q", "-m", "x")
    assert cli.main(["fix", str(git_repo), "--file", "A.java", "--approve",
                     "--out", str(tmp_path / "o")]) == 0
