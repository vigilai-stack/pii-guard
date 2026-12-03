# Sangeeta Sinha | VigilAI Solutions LLC
"""Checks that prove a fix did not break the file and removed the leak.

Each check returns {"name", "ok", "detail"}. "ok" is None when a check
does not apply (for example, a syntax check on a log file).
"""

import json
import os
import shutil
import subprocess
import sys

from . import scanner


def _read(path):
    with open(path, encoding="utf-8", errors="replace") as handle:
        return handle.read()


def syntax_ok(path):
    """(ok, detail) for the file as it is now. ok is None when no
    parser applies to this file type."""
    ext = os.path.splitext(path)[1].lower()
    text = _read(path)
    try:
        if ext == ".java":
            import javalang
            javalang.parse.parse(text)
            return True, "Java parse ok"
        if ext in (".js", ".mjs", ".cjs"):
            node = shutil.which("node")
            if not node:
                return None, "node not installed"
            res = subprocess.run([node, "--check", path], capture_output=True, text=True,
                                 timeout=60)
            return res.returncode == 0, ("node --check ok" if res.returncode == 0
                                         else res.stderr.strip()[-200:])
        if ext == ".json":
            json.loads(text)
            return True, "JSON parse ok"
        if ext in (".yml", ".yaml"):
            import yaml
            list(yaml.safe_load_all(text))
            return True, "YAML parse ok"
        if ext == ".properties":
            for n, line in enumerate(text.splitlines(), 1):
                s = line.strip()
                if s and not s.startswith(("#", "!")) and "=" not in s and ":" not in s:
                    return False, "line %d is not key=value" % n
            return True, "properties parse ok"
        if ext == ".py":
            res = subprocess.run([sys.executable, "-m", "py_compile", path],
                                 capture_output=True, text=True, timeout=60)
            return res.returncode == 0, ("py_compile ok" if res.returncode == 0
                                         else res.stderr.strip()[-200:])
    except Exception as exc:  # parser errors of any kind
        return False, "%s: %s" % (type(exc).__name__, str(exc)[:160])
    return None, "no parser for %s files" % (ext or "these")


def syntax_check(path, before_ok):
    """A fix must not break a file that parsed before."""
    ok, detail = syntax_ok(path)
    if before_ok is None or ok is None:
        return {"name": "syntax", "ok": None, "detail": detail}
    if before_ok is False:
        return {"name": "syntax", "ok": None,
                "detail": "file did not parse before the fix either: " + detail}
    return {"name": "syntax", "ok": bool(ok), "detail": detail}


def leak_gone(root, rel, value_hash):
    """Regression test: the fixed value is no longer found in the file."""
    still = [c for c in scanner.scan_paths(root, [rel])
             if c["valid"] and c["hash"] == value_hash]
    return {"name": "rescan_file", "ok": not still,
            "detail": "value gone from %s" % rel if not still
            else "value still present at line %d" % still[0]["line"]}


def no_new_findings(before, after):
    """Whole-tree rescan: nothing new appeared."""
    new = {c["hash"] for c in after if c["valid"]} - {c["hash"] for c in before if c["valid"]}
    return {"name": "rescan_tree", "ok": not new,
            "detail": "no new findings" if not new else "%d new findings" % len(new)}


def line_count_kept(before_text, path):
    after = _read(path)
    same = before_text.count("\n") == after.count("\n")
    return {"name": "structure", "ok": same,
            "detail": "line count unchanged" if same else "line count changed"}
