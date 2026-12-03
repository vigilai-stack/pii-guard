# Sangeeta Sinha | VigilAI Solutions LLC
import pytest

from pii_guard import sie


def test_no_config_is_clear():
    cfg = sie.config()
    assert cfg["mode"] == "none"
    assert "no SIE numbers" in sie.describe()
    with pytest.raises(sie.SIEUnavailable):
        sie.SIEClient().list_models()


def test_placeholder_key_is_ignored(monkeypatch):
    monkeypatch.setenv("SIE_API_KEY", sie.KEY_PLACEHOLDER)
    assert sie.config()["mode"] == "none"


def test_serverless_mode_never_reveals_key(monkeypatch):
    monkeypatch.setenv("SIE_API_KEY", "sk-test-secret-123")
    cfg = sie.config()
    assert cfg["mode"] == "serverless"
    assert "sk-test-secret-123" not in str(cfg) + sie.describe()


def test_model_override(monkeypatch):
    monkeypatch.setenv("SIE_URL", "http://127.0.0.1:1")
    monkeypatch.setenv("SIE_EMBED_MODEL", "org/other-embed")
    assert sie.config()["models"]["embed"] == "org/other-embed"


def test_live_calls_and_usage(fake_sie):
    c = sie.SIEClient()
    assert "intfloat/multilingual-e5-small" in c.list_models()
    scores = c.classify(["hello"], ["a", "b"])
    assert set(scores[0]) == {"a", "b"}
    assert len(c.embed(["x", "yy"])) == 2
    assert c.rerank("q", ["d1", "d2"])[0] == 1.0
    u = c.usage()
    assert u["mode"] == "self-hosted" and u["calls_live"] == 4 and u["input_tokens"] > 0
    assert all(h.get("Accept") == "application/json" for (_, _, h, _) in fake_sie.seen)


def test_disk_cache_reuses_replies(fake_sie, tmp_path):
    c = sie.SIEClient(cache_dir=str(tmp_path))
    c.embed(["same"])
    c.embed(["same"])
    assert [x["source"] for x in c.calls] == ["live", "cache"]
    for f in tmp_path.iterdir():
        assert "Bearer" not in f.read_text()


def test_serverless_sends_bearer(monkeypatch, fake_sie):
    base = __import__("os").environ["SIE_URL"]
    monkeypatch.setenv("SIE_API_KEY", "sk-test-secret-123")
    monkeypatch.setenv("SIE_API_BASE", base)
    sie.SIEClient().list_models()
    assert fake_sie.seen[-1][2].get("Authorization") == "Bearer sk-test-secret-123"
