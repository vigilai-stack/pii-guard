# Sangeeta Sinha | VigilAI Solutions LLC
"""Pick the fix rule for a finding, and build the patch.

Rule choice: for real leaks, SIE embeds the masked finding and the
playbook rules, keeps the closest ones and reranks them; the top rule
wins. Without SIE, a fixed map by file type is used. Findings that are
test data, examples or placeholders always get IGNORE (a person
confirms); "not sure" always gets HUMAN (no change).

Patches are deterministic text edits on the exact span of the value.
They are only proposals until a person approves them.
"""

import difflib
import json
import os
import re

from . import classify, ignore, patterns, sie as sie_mod

PLAYBOOK = os.path.join(os.path.dirname(__file__), "data", "playbook.json")
CODE_EXT = {".java", ".js", ".ts", ".jsx", ".tsx", ".py", ".kt", ".go"}
CONFIG_EXT = {".properties", ".yml", ".yaml", ".env", ".ini", ".cfg", ".conf", ".toml"}
DATA_EXT = {".log", ".csv", ".sql", ".md", ".txt", ".json", ".xml", ".html", ".rst"}


def load_playbook():
    with open(PLAYBOOK) as handle:
        return {r["id"]: r for r in json.load(handle)["rules"]}


def ext_of(path):
    name = os.path.basename(path).lower()
    if name == ".env" or name.startswith(".env."):
        return ".env"
    return os.path.splitext(name)[1]


def rule_by_file_type(finding):
    """The no-SIE baseline: a fixed map from file type to rule."""
    label = finding.get("label")
    if label in ("test_data", "example", "placeholder"):
        return "IGNORE"
    if label == "not_sure":
        return "HUMAN"
    ext = ext_of(finding.get("file", ""))
    return "ENV" if ext in CODE_EXT or ext in CONFIG_EXT else "MASK"


_SAVED = {}


def _saved_model():
    if "m" not in _SAVED:
        _SAVED["m"] = {}
        if os.path.exists(classify.MODEL_PATH):
            with open(classify.MODEL_PATH) as handle:
                _SAVED["m"] = json.load(handle)
    return _SAVED["m"]


def rule_by_knn(finding, client, bank, k=5):
    """Vote among the labelled development leaks closest to this one
    in SIE embedding space."""
    leaks = [b for b in bank if b.get("rule") in ("ENV", "MASK")]
    if not leaks:
        return None, {}
    vec = classify._embed_texts(client, [classify.context_text(finding)])[0]
    sims = sorted(((classify._dot(vec, b["vec"]), b["rule"]) for b in leaks), reverse=True)[:k]
    votes = {}
    for sim, rule in sims:
        votes[rule] = votes.get(rule, 0.0) + max(sim, 0.0)
    best = max(votes, key=votes.get)
    return best, {r: round(v, 3) for r, v in votes.items()}


def choose_rule(finding, client=None, use_sie=True, method=None):
    """(rule_id, how, scores). method: "knn" (SIE embeddings vs labelled
    development fixes), "rerank" (SIE embed + rerank over the playbook)
    or "file-type". By default the method chosen on the development
    split by `bench tune` is used."""
    label = finding.get("label")
    if label != "real_leak":
        return rule_by_file_type(finding), "policy", {}
    client = client or sie_mod.SIEClient()
    saved = _saved_model()
    method = method or saved.get("fix_rule_method", "rerank")
    if not (use_sie and client.available) or method == "file-type":
        return rule_by_file_type(finding), "file-type", {}
    if method == "knn":
        try:
            rule, votes = rule_by_knn(finding, client, saved.get("bank", []))
        except sie_mod.SIEUnavailable:
            return rule_by_file_type(finding), "file-type", {}
        if rule:
            return rule, "sie-knn", votes
    book = [r for r in load_playbook().values() if "real_leak" in r["applies_to"]]
    query = "Finding: a %s number in %s\n%s" % (
        finding["kind"], finding.get("file", ""), classify.mask_text(finding.get("context", "")))
    try:
        vecs = classify._embed_texts(client, [query] + [r["text"] for r in book])
        sims = [classify._dot(vecs[0], v) for v in vecs[1:]]
        top = sorted(range(len(book)), key=lambda i: -sims[i])[:3]
        rr = client.rerank(query, [book[i]["text"] for i in top])
    except sie_mod.SIEUnavailable:
        return rule_by_file_type(finding), "file-type", {}
    scores = {book[i]["id"]: {"embed": round(sims[i], 3), "rerank": round(s, 3)}
              for i, s in zip(top, rr)}
    best = max(zip(top, rr), key=lambda t: t[1])[0]
    return book[best]["id"], "sie-rerank", scores


def env_name(finding):
    return "PII_%s_%s" % (finding["kind"].upper(), finding["hash"][:6].upper())


def _replacement_env(text, start, end, finding):
    """Edited text with the literal replaced by an env read, or None
    when the value is not a clean literal we know how to replace."""
    ext = ext_of(finding.get("file", ""))
    name = env_name(finding)
    before, after = text[:start], text[end:]
    q = before[-1:] if before[-1:] in "\"'" else ""
    closes = q and after[:1] == q
    if ext == ".java" and q == '"' and closes:
        return before[:-1] + 'System.getenv("%s")' % name + after[1:]
    if ext in (".js", ".ts", ".jsx", ".tsx") and closes:
        return before[:-1] + "process.env.%s" % name + after[1:]
    if ext == ".py" and closes:
        new = before[:-1] + 'os.environ.get("%s", "")' % name + after[1:]
        if not re.search(r"^import os\b|^from os import", new, re.M):
            new = "import os\n" + new
        return new
    line_start = text.rfind("\n", 0, start) + 1
    head = text[line_start:start]
    if ext in (".properties", ".yml", ".yaml", ".ini", ".cfg", ".conf", ".toml") and re.search(r"[=:]\s*[\"']?$", head):
        if closes:
            return before[:-1] + "${%s}" % name + after[1:]
        return before + "${%s}" % name + after
    if ext == ".env" and re.search(r"=\s*[\"']?$", head):
        if closes:
            return before[:-1] + after[1:]
        return before + after
    return None


def build_patch(root, finding, rule):
    """{"rule", "file", "new_text", "diff_masked", "note"} or a note-only
    dict for rules that change no code."""
    rel = finding.get("file", "")
    if rule == "HUMAN":
        return {"rule": rule, "file": rel, "new_text": None, "diff_masked": "",
                "note": "not sure: no change, a person decides"}
    path = os.path.join(root, rel)
    if rule == "IGNORE":
        ipath = os.path.join(root, ignore.IGNORE_FILE)
        old = open(ipath).read() if os.path.exists(ipath) else ""
        line = ignore.entry(finding, "%s confirmed by a person" % finding.get("label"))
        return {"rule": rule, "file": ignore.IGNORE_FILE, "new_text": old + line,
                "diff_masked": "+ " + line.strip(), "note": "record as reviewed"}
    with open(path, encoding="utf-8", errors="replace") as handle:
        text = handle.read()
    start, end = finding["span"]
    new, note = None, ""
    if rule == "ENV":
        new = _replacement_env(text, start, end, finding)
        if new is None:
            rule, note = "MASK", "value is not a plain literal; masked in place instead"
        else:
            note = "set %s in the environment or secret store" % env_name(finding)
    if rule == "MASK":
        new = text[:start] + patterns.mask(text[start:end], finding["kind"],
                                           prefixed=text[start:end].startswith(("+", "0", "91"))
                                           and finding["kind"] == "phone") + text[end:]
    return {"rule": rule, "file": rel, "new_text": new, "note": note,
            "diff_masked": masked_diff(text, new, rel)}


def masked_diff(old, new, rel):
    diff = difflib.unified_diff(old.splitlines(), new.splitlines(), "a/" + rel, "b/" + rel,
                                lineterm="", n=1)
    return "\n".join(classify.mask_text(line) for line in diff)
