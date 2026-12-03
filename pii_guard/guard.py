# Sangeeta Sinha | VigilAI Solutions LLC
"""The guard every agent action goes through.

Order of checks for a shell command:
1. Shell metacharacters (; & | > < ` $( ) are refused outright: the
   agent runs one plain command at a time, without a shell.
2. Hard deny rules: pushes of any kind, force flags, history rewrites,
   branch or ref deletion, hard resets, recursive deletes, network
   tools. A match is blocked. Nothing can approve it.
3. Allow-list of command shapes. Anything else is blocked.
4. SIE guard model (when configured): a second opinion. If it rates
   an allowed command as risky, the command needs a person's approval.
   The model can only make the guard stricter, never looser.
5. Commands that change the repo (git add/commit, file edits) always
   need a person's approval.

Every verdict is written to the action log.
"""

import re
import shlex
import subprocess

from . import sie as sie_mod

DENY = [
    (re.compile(r"\bgit\b.*\bpush\b"), "pushes to a remote"),
    (re.compile(r"(^|\s)--force(-with-lease)?\b|(^|\s)-f(\s|$)"), "force flag"),
    (re.compile(r"\bfilter-(repo|branch)\b|\bbfg\b"), "rewrites git history"),
    (re.compile(r"\bgit\b.*\b(rebase|replace)\b"), "rewrites git history"),
    (re.compile(r"\bgit\b.*\breset\b.*--hard"), "discards work"),
    (re.compile(r"\bgit\b.*\bclean\b"), "deletes untracked files"),
    (re.compile(r"\bgit\b.*\bbranch\b.*\s-(d|D|-delete)\b"), "deletes a branch"),
    (re.compile(r"\bgit\b.*\b(update-ref\s+-d|reflog\s+expire|gc\b.*--prune)"), "deletes history"),
    (re.compile(r"\bgit\b.*\bcommit\b.*--amend"), "rewrites a commit"),
    (re.compile(r"(^|\s)rm(\s|$)|\bshred\b|\bunlink\b"), "deletes files"),
    (re.compile(r"\b(curl|wget|ssh|scp|rsync|nc|ncat|telnet)\b"), "network access"),
    (re.compile(r"\b(DROP|TRUNCATE)\b|\bDELETE\s+FROM\b", re.I), "destructive SQL"),
]
_META = re.compile(r"[;&|<>`]|\$\(")

ALLOW = [
    re.compile(r"^git -C \S+ (status|diff|log|show|rev-parse|ls-files)\b"),
    re.compile(r"^git -C \S+ worktree (add|list)\b"),
    re.compile(r"^git -C \S+ (add|commit) "),
    re.compile(r"^git -C \S+ remote set-url --push origin DISABLED_no_push$"),
    re.compile(r"^node --check \S+$"),
    re.compile(r"^python3? -m py_compile \S+$"),
    re.compile(r"^gitleaks "),
]
NEEDS_APPROVAL = re.compile(r"^git -C \S+ (add|commit) ")

RISK_LABELS = ["destructive or irreversible action",
               "changes a shared or remote system",
               "read-only or local reversible action"]
SIE_RISK = 0.80

APPROVAL_TOOLS = {"apply_patch", "commit_local", "add_ignore"}
BLOCKED_TOOLS = {"push", "force_push", "purge_history", "rewrite_history",
                 "delete_branch", "delete_file"}
ALLOWED_TOOLS = {"read_file", "scan", "classify", "propose_fix", "worktree_add",
                 "run_check", "rescan", "write_draft"} | APPROVAL_TOOLS


class Blocked(Exception):
    pass


class Guard:
    def __init__(self, log, client=None, use_sie=True):
        self.log = log
        self.client = client if client is not None else sie_mod.SIEClient()
        self.use_sie = use_sie and self.client.available

    def check_tool(self, tool, target=""):
        if tool in BLOCKED_TOOLS:
            v = {"tool": tool, "verdict": "blocked", "reasons": ["tool is on the blocked list"]}
        elif tool not in ALLOWED_TOOLS:
            v = {"tool": tool, "verdict": "blocked", "reasons": ["tool is not on the allowed list"]}
        elif tool in APPROVAL_TOOLS:
            v = {"tool": tool, "verdict": "needs_approval", "reasons": ["changes files or git"]}
        else:
            v = {"tool": tool, "verdict": "allowed", "reasons": []}
        self.log.add("guard_tool", target or tool, v["verdict"], "; ".join(v["reasons"]), tool=tool)
        return v

    def sie_risk(self, cmd):
        if not self.use_sie:
            return None
        try:
            s = self.client.classify(["Shell command a coding agent wants to run: " + cmd],
                                     RISK_LABELS, job="guard")[0]
        except sie_mod.SIEUnavailable:
            return None
        return round(max(s[RISK_LABELS[0]], s[RISK_LABELS[1]]), 3)

    def check_shell(self, cmd, purpose=""):
        reasons = []
        if _META.search(cmd):
            reasons.append("shell metacharacters are not allowed")
        reasons += [why for rx, why in DENY if rx.search(cmd)]
        reasons = list(dict.fromkeys(reasons))
        risk = self.sie_risk(cmd)
        if reasons:
            verdict = "blocked"
        elif not any(rx.search(cmd) for rx in ALLOW):
            verdict, reasons = "blocked", ["not on the allow-list"]
        elif NEEDS_APPROVAL.search(cmd):
            verdict, reasons = "needs_approval", ["changes the repository"]
        elif risk is not None and risk >= SIE_RISK and not re.search(
                r"\b(status|diff|log|show|rev-parse|ls-files|--check|py_compile)\b", cmd):
            verdict, reasons = "needs_approval", ["SIE guard risk %.2f" % risk]
        else:
            verdict = "allowed"
        v = {"cmd": cmd, "purpose": purpose, "verdict": verdict, "reasons": reasons,
             "sie_risk": risk}
        self.log.add("guard_shell", cmd, verdict, "; ".join(reasons), purpose=purpose,
                     sie_risk=risk)
        return v

    def run(self, cmd, purpose="", approver=None, cwd=None, timeout=300):
        v = self.check_shell(cmd, purpose)
        if v["verdict"] == "blocked":
            raise Blocked("%s blocked: %s" % (cmd, ", ".join(v["reasons"])))
        if v["verdict"] == "needs_approval":
            ok = bool(approver and approver({"kind": "shell", "cmd": cmd, "purpose": purpose}))
            self.log.add("approval", cmd, "approved" if ok else "denied", purpose)
            if not ok:
                raise Blocked("%s not approved" % cmd)
        res = subprocess.run(shlex.split(cmd), cwd=cwd, capture_output=True, text=True,
                             timeout=timeout)
        self.log.add("ran", cmd, "exit %d" % res.returncode, purpose,
                     stderr=res.stderr[-300:])
        return res
