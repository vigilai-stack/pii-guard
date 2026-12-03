# Sangeeta Sinha | VigilAI Solutions LLC
from pii_guard import classify, sie, synth

R = synth.rng(21)
PAN = synth.pan(R, "P")
AAD = synth.aadhaar(R)


def _cand(kind, value, path, context, valid=True, reason="", h="x"):
    return {"kind": kind, "value": value, "file": path, "line": 1, "context": context,
            "valid": valid, "reason": reason, "masked": "***", "hash": h, "span": (0, 1),
            "source": path, "origin": "tree"}


def rules(c):
    return classify.RulesClassifier().classify_one(c)[0]


def test_real_leak_in_env_file():
    assert rules(_cand("pan", PAN, "config.env", "PAN_NUMBER=%s" % PAN)) == "real_leak"


def test_test_data_in_test_file():
    assert rules(_cand("aadhaar", AAD, "tests/test_kyc.py", "# test fixture: fake identity")) == "test_data"


def test_placeholder_words():
    assert rules(_cand("pan", PAN, "c.py", 'PAN = "%s"  # placeholder, replace in prod' % PAN)) == "placeholder"


def test_bare_context_is_not_sure():
    assert rules(_cand("pan", PAN, "notes.txt", PAN)) == "not_sure"


def test_unknown_upi_handle_is_not_sure():
    c = _cand("upi", "ravi@madeupbank", "pay.py", "pay to ravi@madeupbank",
              reason="unknown bank handle madeupbank")
    assert rules(c) == "not_sure"


def test_mask_text_hides_values_before_sie():
    text = "aadhaar %s pan %s" % (AAD, PAN)
    masked = classify.mask_text(text)
    assert AAD not in masked and PAN not in masked


def test_no_sie_falls_back_to_rules_and_says_so():
    findings, backend, stats = classify.classify_candidates(
        [_cand("pan", PAN, "a.env", "PAN=%s" % PAN)])
    assert backend == "rules"
    assert "SIE is not configured" in stats["note"]


def test_forced_sie_mode_without_sie_raises():
    try:
        classify.classify_candidates([_cand("pan", PAN, "a.env", "PAN=x")], mode="sie")
    except sie.SIEUnavailable:
        return
    raise AssertionError("expected SIEUnavailable")


def test_clustering_and_cleared_counts():
    cands = [_cand("pan", PAN, "a.py", "PAN=x", h="same"), _cand("pan", PAN, "b.py", "PAN=x", h="same"),
             _cand("aadhaar", "111111111111", "c.py", "x", valid=False)]
    findings, _, stats = classify.classify_candidates(cands)
    assert len(findings) == 1 and len(findings[0]["locations"]) == 2
    assert stats["cleared_by_checks"] == 1


def test_hybrid_with_sie_sends_masked_text_only(fake_sie):
    findings, backend, _ = classify.classify_candidates(
        [_cand("pan", PAN, "a.env", "PAN_NUMBER=%s" % PAN)], mode="hybrid")
    assert backend.startswith("hybrid")
    bodies = [json for (_, _, _, json) in fake_sie.seen if json]
    assert bodies and all(PAN not in str(b) for b in bodies)
    assert findings[0]["label"] in classify.ALL_LABELS


def test_auto_falls_back_when_sie_breaks(monkeypatch):
    monkeypatch.setenv("SIE_URL", "http://127.0.0.1:9")   # nothing listens here
    client = sie.SIEClient(retries=1, timeout=2)
    findings, backend, stats = classify.classify_candidates(
        [_cand("pan", PAN, "a.env", "PAN=%s" % PAN)], client=client)
    assert backend == "rules" and "fell back to rules" in stats["note"]
