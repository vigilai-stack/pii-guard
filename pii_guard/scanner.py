# Sangeeta Sinha | VigilAI Solutions LLC
"""Walk a repo and its git history, and pull out PII candidates.

Two sources. The working tree: every readable text file under the
root, skipping binary files and the usual noise directories. Git
history: every added line in every commit, so a leak that was
removed from the tree still shows up with its commit.

A candidate carries file, line and the lines around it, so a human
can judge it without opening the repo. Candidates that fail the
deterministic checks are kept too, marked invalid, because the
difference between what the patterns catch and what they clear is
part of the measured result.
"""

import os
import re
import subprocess

from . import patterns

SKIP_DIRS = {
    ".git", "__pycache__", ".venv", "venv", "node_modules", ".tox",
    ".eggs", "dist", ".idea", ".vscode", "venv313", ".pii-guard", ".pytest_cache", ".mypy_cache",
}

SKIP_SUFFIXES = {
    ".pyc", ".pyo", ".so", ".dll", ".exe", ".bin", ".dat", ".png",
    ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip", ".tar", ".gz",
    ".whl", ".woff", ".woff2", ".ttf", ".eot", ".mp3", ".mp4",
}

# PII Guard's own bookkeeping files, never repo content.
SKIP_FILES = {"ground_truth.json", "history_truth.json", "labels.json",
              ".piiguardignore"}

MAX_FILE_BYTES = 2 * 1024 * 1024
CONTEXT_LINES = 2


def _is_phone(text, start, end, match_text):
    """True when a phone candidate counts. Mirrors the UPI rule:
    a +91, 91 or 0 prefixed number always counts; a bare 10 digit
    number counts only with a phone word within 80 characters.
    The same rule runs inside patterns.find_candidates, so the
    history scan sees it too. This is the tree scan gate, run
    against the full file text."""
    digits = re.sub(r"\D", "", match_text)
    raw = match_text.strip()
    if raw.startswith(("+91", "91", "0")) and len(digits) > 10:
        return True
    return patterns._phone_context_ok(text, start, end)


def _is_text(path):
    try:
        with open(path, "rb") as handle:
            chunk = handle.read(8192)
    except OSError:
        return False
    if b"\x00" in chunk:
        return False
    return True


def scan_file(path, rel):
    """Candidates in one file. Each gets line number and context."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            lines = handle.readlines()
    except OSError:
        return []
    text = "".join(lines)
    found = patterns.find_candidates(text, rel)
    out = []
    for cand in found:
        start, _ = cand["span"]
        if cand["kind"] == "phone":
            raw = text[cand["span"][0]:cand["span"][1]]
            if not _is_phone(text, cand["span"][0], cand["span"][1], raw):
                continue
        line_no = text.count("\n", 0, start) + 1
        low = max(0, line_no - 1 - CONTEXT_LINES)
        high = min(len(lines), line_no + CONTEXT_LINES)
        cand = dict(cand)
        cand["file"] = rel
        cand["line"] = line_no
        cand["context"] = "".join(lines[low:high]).rstrip("\n")
        cand["origin"] = "tree"
        out.append(cand)
    return out


def scan_paths(root, rel_paths):
    """Candidates in a chosen list of files under root (pre-commit
    mode: only the staged files). Missing or binary files are skipped."""
    root = os.path.abspath(root)
    out = []
    for rel in rel_paths:
        path = os.path.join(root, rel)
        if not os.path.isfile(path):
            continue
        if os.path.basename(rel) in SKIP_FILES:
            continue
        if os.path.splitext(rel)[1].lower() in SKIP_SUFFIXES:
            continue
        try:
            if os.path.getsize(path) > MAX_FILE_BYTES:
                continue
        except OSError:
            continue
        if _is_text(path):
            out.extend(scan_file(path, rel))
    return out


def staged_files(repo):
    """Files staged for commit (added, copied, modified, renamed)."""
    out = _run_git(repo, ["diff", "--cached", "--name-only",
                          "--diff-filter=ACMR"])
    return [line for line in out.splitlines() if line.strip()]


def scan_tree(root):
    """Candidates in the working tree of a repo or folder."""
    root = os.path.abspath(root)
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in sorted(filenames):
            if name in SKIP_FILES:
                continue
            if os.path.splitext(name)[1].lower() in SKIP_SUFFIXES:
                continue
            path = os.path.join(dirpath, name)
            try:
                if os.path.getsize(path) > MAX_FILE_BYTES:
                    continue
            except OSError:
                continue
            if not _is_text(path):
                continue
            rel = os.path.relpath(path, root)
            out.extend(scan_file(path, rel))
    return out


def _run_git(repo, args):
    result = subprocess.run(
        ["git", "-C", repo] + args,
        capture_output=True, text=True, timeout=300,
    )
    if result.returncode != 0:
        raise RuntimeError("git failed: " + " ".join(args) + ": "
                           + result.stderr.strip()[:200])
    return result.stdout


def scan_git_history(repo, max_commits=None):
    """Candidates in added lines across the whole git history.

    Reads `git log --all -p -U0` once and parses it, so one pass
    covers every commit. Each candidate carries its commit hash,
    author and date. Removed lines are skipped: only lines that
    were added can carry a leak into the history.
    """
    try:
        commits = _run_git(repo, ["log", "--all", "--format=%H %an %ad",
                                  "--date=short"]).splitlines()
    except (RuntimeError, FileNotFoundError, subprocess.TimeoutExpired):
        return []
    if max_commits:
        commits = commits[:max_commits]
    if not commits:
        return []

    try:
        raw = _run_git(repo, ["log", "--all", "-p", "-U0", "--date=short",
                              "--format=COMMIT %H %an %ad"])
    except (RuntimeError, FileNotFoundError, subprocess.TimeoutExpired):
        return []

    out = []
    commit = None
    author = ""
    date = ""
    current_file = ""
    for line in raw.splitlines():
        if line.startswith("COMMIT "):
            parts = line.split(" ")
            commit = parts[1] if len(parts) > 1 else ""
            date = parts[-1] if len(parts) > 2 else ""
            author = " ".join(parts[2:-1])
            continue
        if line.startswith("+++ b/"):
            current_file = line[6:]
            continue
        if line.startswith("+++ "):
            current_file = line[4:]
            continue
        if not line.startswith("+") or line.startswith("+++"):
            continue
        body = line[1:]
        for cand in patterns.find_candidates(body, current_file):
            cand = dict(cand)
            cand["file"] = current_file
            cand["line"] = 0
            cand["context"] = body.strip()[:300]
            cand["origin"] = "history"
            cand["commit"] = commit or ""
            cand["author"] = author
            cand["date"] = date
            out.append(cand)
    return out


def count_lines(root):
    """Lines of code under a root, for the Day 4 repo size check."""
    total = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            if os.path.splitext(name)[1].lower() in SKIP_SUFFIXES:
                continue
            path = os.path.join(dirpath, name)
            try:
                if os.path.getsize(path) > MAX_FILE_BYTES:
                    continue
                with open(path, "rb") as handle:
                    total += handle.read().count(b"\n")
            except OSError:
                continue
    return total
