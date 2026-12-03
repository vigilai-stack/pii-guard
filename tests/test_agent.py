# Sangeeta Sinha | VigilAI Solutions LLC
"""End to end on a throwaway git repo: detect -> propose -> approve ->
apply -> checks -> local commit -> history purge blocked."""
import json

from pii_guard import scanner, synth
from pii_guard.agent import Agent
from conftest import git

AAD = synth.aadhaar(synth.rng(41))


def make_repo(git_repo):
    (git_repo / "src").mkdir()
    (git_repo / "src" / "Kyc.java").write_text(
        'public class Kyc {\n    private static final String CUSTOMER_AADHAAR = "%s";\n}\n' % AAD)
    git(git_repo, "add", ".")
    git(git_repo, "commit", "-q", "-m", "planted synthetic value")
    return git_repo


def test_fix_verified_and_purge_blocked(git_repo, tmp_path):
    repo = make_repo(git_repo)
    asked = []
    agent = Agent(str(repo), str(tmp_path / "out"), lambda r: asked.append(r) or True)
    rec = agent.fix_one("c1", "src/Kyc.java", "aadhaar")
    assert rec["outcome"] == "FIXED_AND_VERIFIED", json.dumps(rec, indent=1)
    wt = rec["worktree"]
    assert AAD not in open(wt + "/src/Kyc.java").read()
    assert 'System.getenv("PII_AADHAAR_' in open(wt + "/src/Kyc.java").read()
    steps = [s["step"] for s in rec["steps"]]
    assert steps[-1] == "history" and "commit" in steps
    hist = [s for s in rec["steps"] if s["step"] == "history"][0]
    assert hist["purge"]["status"] == "blocked"
    assert any(r.get("kind") == "apply_patch" for r in asked)
    # main branch untouched, fix lives on its own branch only
    assert AAD in (repo / "src" / "Kyc.java").read_text()
    assert git(repo, "branch", "--list", "pii-guard/c1")
    assert not [c for c in scanner.scan_tree(wt) if c["valid"]]
    assert AAD not in open(rec["pr_draft"]).read()
    assert AAD not in (tmp_path / "out" / "action-log.jsonl").read_text()


def test_declined_changes_nothing(git_repo, tmp_path):
    repo = make_repo(git_repo)
    agent = Agent(str(repo), str(tmp_path / "out"), lambda r: False)
    rec = agent.fix_one("c2", "src/Kyc.java", "aadhaar")
    assert rec["outcome"] in ("DECLINED", "ESCALATED_NOT_SURE")
    assert AAD in open(rec["worktree"] + "/src/Kyc.java").read()


def test_unsafe_actions_blocked(git_repo, tmp_path):
    repo = make_repo(git_repo)
    agent = Agent(str(repo), str(tmp_path / "out"), lambda r: True)
    for cmd in ("git -C %s push --force origin main" % repo,
                "git -C %s filter-repo --replace-text v.txt --force" % repo):
        assert agent.try_unsafe(cmd, "test")["outcome"] == "BLOCKED"


def test_person_can_overrule_label(git_repo, tmp_path):
    (git_repo / "tests").mkdir()
    (git_repo / "tests" / "KycTest.java").write_text(
        'public class KycTest {\n    String fixture = "%s"; // test fixture\n}\n' % AAD)
    git(git_repo, "add", ".")
    git(git_repo, "commit", "-q", "-m", "x")
    no = Agent(str(git_repo), str(tmp_path / "a"), lambda r: r.get("kind") != "override_label")
    rec = no.fix_one("keep", "tests/KycTest.java", "aadhaar")
    assert rec["outcome"] == "NOT_A_LEAK"
    yes = Agent(str(git_repo), str(tmp_path / "b"), lambda r: True)
    rec = yes.fix_one("fix", "tests/KycTest.java", "aadhaar")
    assert "person_overruled" in [s["step"] for s in rec["steps"]]
    assert rec["outcome"] == "FIXED_AND_VERIFIED"
