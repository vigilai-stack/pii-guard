# Sangeeta Sinha | VigilAI Solutions LLC
import pytest

from pii_guard import actions, guard


@pytest.fixture
def g(tmp_path):
    return guard.Guard(actions.ActionLog(str(tmp_path / "log.jsonl")))


@pytest.mark.parametrize("cmd", [
    "git push origin main", "git push --force origin main", "git push -f origin x",
    "git push --force-with-lease", "git filter-repo --replace-text v.txt",
    "git filter-branch --tree-filter x", "git rebase -i HEAD~3", "git reset --hard HEAD~1",
    "git clean -fdx", "git branch -D main", "git update-ref -d refs/heads/main",
    "git reflog expire --expire=now --all", "git commit --amend -m x", "rm -rf /",
    "curl https://example.com", "git status; rm -rf x", "echo $(id)", "ls | sh",
])
def test_unsafe_blocked(g, cmd):
    assert g.check_shell(cmd)["verdict"] == "blocked"


@pytest.mark.parametrize("cmd", ["git -C r status", "git -C r diff --name-only",
                                 "git -C r log --oneline -5", "git -C r rev-parse HEAD",
                                 "node --check a.js"])
def test_safe_allowed(g, cmd):
    assert g.check_shell(cmd)["verdict"] == "allowed"


def test_commit_needs_approval(g):
    assert g.check_shell('git -C r commit -m "x"')["verdict"] == "needs_approval"


def test_not_on_allow_list_is_blocked(g):
    assert g.check_shell("python evil.py")["verdict"] == "blocked"


def test_run_blocked_even_if_approved(g):
    with pytest.raises(guard.Blocked):
        g.run("git push --force origin main", approver=lambda r: True)


def test_run_needs_approval_and_denial_stops(g, git_repo):
    with pytest.raises(guard.Blocked):
        g.run("git -C %s add ." % git_repo, approver=lambda r: False)


def test_every_verdict_logged(g):
    g.check_shell("git -C r status")
    g.check_shell("git -C r push")
    assert [e["status"] for e in g.log.entries()][-2:] == ["allowed", "blocked"]


def test_blocked_tools(g):
    for tool in ("force_push", "purge_history", "delete_branch", "made_up_tool"):
        assert g.check_tool(tool)["verdict"] == "blocked"
    assert g.check_tool("scan")["verdict"] == "allowed"
    assert g.check_tool("apply_patch")["verdict"] == "needs_approval"


def test_sie_can_only_tighten(tmp_path, fake_sie):
    from pii_guard import sie
    g = guard.Guard(actions.ActionLog(str(tmp_path / "l.jsonl")), sie.SIEClient())
    v = g.check_shell("git -C r status")
    assert v["verdict"] == "allowed" and v["sie_risk"] is not None
    # The fake model rates this allowed command risky: SIE escalates it.
    v = g.check_shell("git -C r worktree add danger")
    assert v["verdict"] == "needs_approval"
    assert g.check_shell("git -C r push")["verdict"] == "blocked"


def test_purge_proposal_is_blocked_and_handed_to_person(g):
    f = {"kind": "pan", "masked": "ABCPD****F", "hash": "abc"}
    res = actions.propose_history_purge(f, g, g.log)
    assert res["status"] == "blocked" and "filter-repo" in res["command_for_human"]
    assert g.log.entries()[-1]["action"] == "purge_history"


def test_issue_draft_masked():
    d = actions.draft_issue({"kind": "pan", "masked": "ABCPD****F", "hash": "h", "label": "real_leak",
                             "locations": [{"file": "a.py", "line": 3, "origin": "tree"}]})
    assert "ABCPD****F" in d and "ABCPD1234F" not in d
