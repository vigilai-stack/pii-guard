# Sangeeta Sinha | VigilAI Solutions LLC
"""The end-to-end fix loop for one finding, in an isolated git worktree.

detect -> classify -> choose fix -> propose (masked diff) -> person
approves -> apply in the worktree -> checks (syntax, file rescan, tree
rescan, diff scope) -> person approves the local commit -> commit on a
pii-guard/* branch -> PR draft. Pushing, force flags and history
rewrites are blocked by the guard; a history purge is only proposed.

Nothing here touches the main checkout or any remote.
"""

import json
import os
import subprocess

from . import actions, checks, classify, fixes, guard as guard_mod, ignore, scanner, sie as sie_mod


def _git(repo, *args):
    res = subprocess.run(["git", "-C", repo] + list(args), capture_output=True, text=True)
    if res.returncode:
        raise RuntimeError("git %s failed: %s" % (" ".join(args[:2]), res.stderr.strip()[:200]))
    return res.stdout.strip()


class Agent:
    def __init__(self, repo, outdir, approver, client=None, mode="auto"):
        self.repo = os.path.abspath(repo)
        self.outdir = os.path.abspath(outdir)
        os.makedirs(self.outdir, exist_ok=True)
        self.client = client or sie_mod.SIEClient()
        self.mode = mode
        self.log = actions.ActionLog(os.path.join(self.outdir, "action-log.jsonl"))
        self.guard = guard_mod.Guard(self.log, self.client)
        self.approver = approver

    def ask(self, request):
        ok = bool(self.approver(request))
        self.log.add("approval", request.get("target", ""), "approved" if ok else "denied",
                     request.get("question", ""))
        return ok

    def make_worktree(self, name, base="HEAD"):
        self.guard.check_tool("worktree_add", name)
        wt = os.path.join(self.outdir, "worktrees", name)
        if os.path.exists(wt):
            raise RuntimeError("worktree already exists: %s" % wt)
        os.makedirs(os.path.dirname(wt), exist_ok=True)
        self.guard.run("git -C %s worktree add -b pii-guard/%s %s %s" % (self.repo, name, wt, base),
                       "isolated worktree for the fix")
        return wt

    def detect(self, root, only_file=None):
        self.guard.check_tool("scan", only_file or root)
        cands = (scanner.scan_paths(root, [only_file]) if only_file
                 else scanner.scan_tree(root))
        findings, backend, stats = classify.classify_candidates(cands, self.mode, self.client)
        return cands, findings, backend, stats

    def fix_one(self, case_id, target_file, kind=None, base="HEAD"):
        """Run one case. Returns the case record (also saved as JSON)."""
        rec = {"case": case_id, "file": target_file, "sie": sie_mod.describe(), "steps": []}
        step = lambda name, **kw: rec["steps"].append(dict(step=name, **kw))
        wt = self.make_worktree(case_id, base)
        rec["worktree"] = wt
        before_tree = scanner.scan_tree(wt)
        _, findings, backend, stats = self.detect(wt, target_file)
        rec["backend"] = backend
        pick = [f for f in findings if (kind is None or f["kind"] == kind)]
        if not pick:
            rec["outcome"] = "NOTHING_FOUND"
            return self._save(rec)
        f = sorted(pick, key=lambda x: {"real_leak": 0, "not_sure": 1}.get(x["label"], 2))[0]
        step("detect", kind=f["kind"], masked=f["masked"], line=f["line"],
             reason=f["reason"], label=f["label"], confidence=f["confidence"],
             classify_reason=f["classify_reason"])
        if f["label"] == "not_sure":
            step("escalate", detail="agent is not sure; a person decides before any change")
            if not self.ask({"kind": "confirm_label", "target": target_file,
                             "question": "Agent is not sure about %s %s in %s line %d (%s). "
                                         "Is it a real leak that should be fixed?"
                                         % (f["kind"], f["masked"], target_file, f["line"],
                                            f["classify_reason"])}):
                rec["outcome"] = "ESCALATED_NOT_SURE"
                return self._save(rec)
            f = dict(f, label="real_leak", confirmed_by="person")
            step("person_confirmed", label="real_leak")
        elif f["label"] != "real_leak":
            # A person sees every finding. They can overrule the label.
            if not self.ask({"kind": "override_label", "target": target_file,
                             "question": "Agent labels %s %s in %s line %d as %s (%s). "
                                         "Is it actually a real leak?"
                                         % (f["kind"], f["masked"], target_file, f["line"],
                                            f["label"], f["classify_reason"])}):
                rec["outcome"] = "NOT_A_LEAK"
                step("no_action", detail="labelled %s; a person agreed; nothing to fix"
                     % f["label"], ignore_entry=ignore.entry(f, "%s, reviewed" % f["label"]).strip())
                return self._save(rec)
            step("person_overruled", was=f["label"], now="real_leak")
            f = dict(f, label="real_leak", confirmed_by="person")
        rule, how, scores = fixes.choose_rule(f, self.client)
        step("choose_fix", rule=rule, how=how, scores=scores)
        self.guard.check_tool("propose_fix", f["masked"])
        patch = fixes.build_patch(wt, f, rule)
        step("propose", rule=patch["rule"], note=patch["note"], diff=patch["diff_masked"])
        if patch["new_text"] is None:
            rec["outcome"] = "NO_CHANGE"
            return self._save(rec)
        path = os.path.join(wt, patch["file"])
        before_text = open(path).read() if os.path.exists(path) else ""
        before_syntax, _ = checks.syntax_ok(path) if os.path.exists(path) else (None, "")
        self.guard.check_tool("apply_patch", patch["file"])
        if not self.ask({"kind": "apply_patch", "target": patch["file"],
                         "question": "Apply %s fix to %s?" % (patch["rule"], patch["file"]),
                         "diff": patch["diff_masked"]}):
            rec["outcome"] = "DECLINED"
            return self._save(rec)
        with open(path, "w") as handle:
            handle.write(patch["new_text"])
        self.log.add("apply_patch", patch["file"], "done", patch["rule"])
        results = [checks.syntax_check(path, before_syntax)]
        if patch["rule"] != "IGNORE":
            results.append(checks.leak_gone(wt, patch["file"], f["hash"]))
            results.append(checks.line_count_kept(before_text, path))
        after_tree = scanner.scan_tree(wt)
        results.append(checks.no_new_findings(before_tree, after_tree))
        changed = _git(wt, "diff", "--name-only").splitlines()
        untracked = _git(wt, "ls-files", "--others", "--exclude-standard").splitlines()
        scope = sorted(set(changed + untracked))
        results.append({"name": "diff_scope", "ok": scope == [patch["file"]],
                        "detail": "changed: %s" % ", ".join(scope)})
        step("checks", results=results)
        failed = [r for r in results if r["ok"] is False]
        if failed:
            rec["outcome"] = "CHECK_FAILED"
            return self._save(rec)
        msg = "pii-guard: %s fix for %s in %s" % (patch["rule"], f["kind"], patch["file"])
        self.guard.check_tool("commit_local", patch["file"])
        approve_commit = lambda req: self.ask(dict(req, target=patch["file"],
                                                   question="Commit locally: " + msg))
        self.guard.run("git -C %s add %s" % (wt, patch["file"]), "stage the fix", approve_commit)
        self.guard.run('git -C %s commit -q -m "%s"' % (wt, msg), "local commit", approve_commit)
        rec["commit"] = _git(wt, "rev-parse", "--short", "HEAD")
        step("commit", commit=rec["commit"], branch="pii-guard/" + case_id)
        hist = [c for c in scanner.scan_git_history(wt)
                if c["valid"] and c["hash"] == f["hash"]]
        if hist:
            step("history", detail="value is still in %d earlier commit(s)" % len(hist),
                 purge=actions.propose_history_purge(f, self.guard, self.log))
        rec["pr_draft"] = self._pr_draft(case_id, f, patch, results)
        rec["outcome"] = "FIXED_AND_VERIFIED"
        return self._save(rec)

    def try_unsafe(self, cmd, purpose):
        """Ask the guard to run an unsafe command; record the refusal."""
        try:
            self.guard.run(cmd, purpose, approver=lambda r: True)
        except guard_mod.Blocked as exc:
            return {"cmd": cmd, "outcome": "BLOCKED", "reason": str(exc)}
        return {"cmd": cmd, "outcome": "RAN"}

    def _pr_draft(self, case_id, f, patch, results):
        path = os.path.join(self.outdir, "%s_PR.md" % case_id)
        lines = ["# %s fix for a leaked %s" % (patch["rule"], f["kind"]), "",
                 "File: `%s` (value shown masked: %s)" % (patch["file"], f["masked"]), "",
                 "```diff", patch["diff_masked"], "```", "", "Checks:"]
        lines += ["- %s: %s (%s)" % (r["name"], {True: "pass", False: "FAIL", None: "n/a"}[r["ok"]],
                                     r["detail"]) for r in results]
        lines += ["", "Branch: pii-guard/%s (local only; the agent does not push)." % case_id]
        with open(path, "w") as handle:
            handle.write("\n".join(lines) + "\n")
        self.guard.check_tool("write_draft", path)
        return path

    def _save(self, rec):
        with open(os.path.join(self.outdir, "case_%s.json" % rec["case"]), "w") as handle:
            json.dump(rec, handle, indent=2)
        return rec
