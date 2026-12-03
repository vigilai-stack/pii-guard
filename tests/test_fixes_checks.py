# Sangeeta Sinha | VigilAI Solutions LLC
import pytest

from pii_guard import checks, classify, fixes, ignore, policy, scanner, synth

R = synth.rng(31)
AAD = synth.aadhaar(R)
UPI = synth.upi(R)


def finding_for(root, rel, label="real_leak"):
    cands = [c for c in scanner.scan_paths(str(root), [rel]) if c["valid"]]
    findings, _, _ = classify.classify_candidates(cands, "rules")
    f = findings[0]
    f["label"] = label
    return f


@pytest.mark.parametrize("rel,text,expect", [
    ("A.java", 'class A {\n  String id = "%s";\n}\n' % AAD, 'System.getenv("PII_AADHAAR_'),
    ("a.js", 'const id = "%s";\n' % AAD, "process.env.PII_AADHAAR_"),
    ("a.py", 'ID = "%s"\n' % AAD, 'os.environ.get("PII_AADHAAR_'),
    ("app.properties", "payee.vpa=%s\n" % UPI, "${PII_UPI_"),
    ("app.yml", "payee:\n  vpa: %s\n" % UPI, "${PII_UPI_"),
])
def test_env_fix_by_file_type(tmp_path, rel, text, expect):
    (tmp_path / rel).write_text(text)
    f = finding_for(tmp_path, rel)
    patch = fixes.build_patch(str(tmp_path), f, "ENV")
    assert patch["rule"] == "ENV" and expect in patch["new_text"]
    assert AAD not in patch["new_text"] and UPI not in patch["new_text"]
    assert AAD not in patch["diff_masked"] and UPI not in patch["diff_masked"]
    (tmp_path / rel).write_text(patch["new_text"])
    assert checks.syntax_ok(str(tmp_path / rel))[0] in (True, None)
    assert checks.leak_gone(str(tmp_path), rel, f["hash"])["ok"]


def test_env_falls_back_to_mask_when_not_a_literal(tmp_path):
    (tmp_path / "notes.txt").write_text("customer aadhaar %s on file\n" % AAD)
    f = finding_for(tmp_path, "notes.txt")
    patch = fixes.build_patch(str(tmp_path), f, "ENV")
    assert patch["rule"] == "MASK" and "XXXX-XXXX-" + AAD[-4:] in patch["new_text"]


def test_rule_by_file_type_policy():
    assert fixes.rule_by_file_type({"label": "test_data", "file": "a.py"}) == "IGNORE"
    assert fixes.rule_by_file_type({"label": "not_sure", "file": "a.py"}) == "HUMAN"
    assert fixes.rule_by_file_type({"label": "real_leak", "file": "a.log"}) == "MASK"
    assert fixes.rule_by_file_type({"label": "real_leak", "file": "A.java"}) == "ENV"


def test_choose_rule_without_sie_uses_file_type():
    rule, how, _ = fixes.choose_rule({"label": "real_leak", "file": "A.java", "kind": "pan"})
    assert (rule, how) == ("ENV", "file-type")


def test_ignore_patch_and_apply(tmp_path):
    (tmp_path / "t.py").write_text('ID = "%s"  # test fixture\n' % AAD)
    f = finding_for(tmp_path, "t.py", label="test_data")
    patch = fixes.build_patch(str(tmp_path), f, "IGNORE")
    (tmp_path / ignore.IGNORE_FILE).write_text(patch["new_text"])
    kept, ignored = ignore.apply([f], str(tmp_path))
    assert kept == [] and len(ignored) == 1
    assert AAD not in patch["new_text"]


def test_syntax_checks(tmp_path):
    (tmp_path / "bad.java").write_text("class A { void f( }")
    (tmp_path / "bad.json").write_text("{")
    (tmp_path / "ok.yml").write_text("a: 1\n")
    assert checks.syntax_ok(str(tmp_path / "bad.java"))[0] is False
    assert checks.syntax_ok(str(tmp_path / "bad.json"))[0] is False
    assert checks.syntax_ok(str(tmp_path / "ok.yml"))[0] is True
    # A file that did not parse before is not blamed on the fix.
    assert checks.syntax_check(str(tmp_path / "bad.json"), False)["ok"] is None


def test_policy_wording_is_correct():
    text = " ".join(policy.ACTION.values()) + " ".join(
        policy.law_line(k) for k in ("aadhaar", "pan", "gstin", "upi", "phone"))
    low = text.lower()
    assert "revoke" not in low and "upi pin" not in low and "change the pin" not in low
    assert "29(4)" in text and "DPDP" in text
    assert policy.severity("pan", "ABCPD1234F") != policy.severity("pan", "ABCCD1234F")


def test_gstin_business_holder_is_low_severity():
    firm = synth.gstin(synth.rng(1), holder="C")
    person = synth.gstin(synth.rng(1), holder="P")
    assert policy.severity("gstin", firm) == "low"
    assert policy.severity("gstin", person) != "low"
