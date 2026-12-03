# Sangeeta Sinha | VigilAI Solutions LLC
"""Triage report: what it is, where, why it matters, what to do.
Masked values and hashes only."""

import datetime

from . import policy, sie as sie_mod

LABEL_WORDS = {"real_leak": "real leak", "test_data": "test data", "example": "example",
               "placeholder": "placeholder", "not_sure": "not sure"}
ORDER = {"real_leak": 0, "not_sure": 1, "test_data": 2, "example": 3, "placeholder": 4}


def _loc(loc):
    if loc.get("origin") == "history":
        return "- %s, commit %s" % (loc["file"], (loc.get("commit") or "")[:10])
    return "- %s, line %d" % (loc["file"], loc.get("line", 0))


def build_report(findings, repo_name, stats=None, ignored=()):
    stats = stats or {}
    rows = sorted(findings, key=lambda f: ORDER.get(f["label"], 9))
    counts = {}
    for f in findings:
        counts[f["label"]] = counts.get(f["label"], 0) + 1
    out = ["# PII Guard triage report: %s" % repo_name, "",
           "Date: %s" % datetime.date.today().isoformat(),
           sie_mod.describe(), "Classifier: %s" % stats.get("backend", "?"), ""]
    if stats.get("note"):
        out += ["Note: %s" % stats["note"], ""]
    out += ["Candidates: %d, cleared by the checks: %d, findings: %d (%s). Accepted earlier in "
            ".piiguardignore: %d." % (stats.get("candidates", 0), stats.get("cleared_by_checks", 0),
                                       len(findings), ", ".join("%s %d" % (LABEL_WORDS[k], v)
                                                                for k, v in sorted(counts.items())),
                                       len(ignored)),
            "", "Values are masked. No full number is stored in this report.",
            "These law lines are pointers for engineers, not legal advice.", ""]
    for f in rows:
        value = f.get("value", "")
        out += ["## %s %s (%s)" % (f["kind"].upper(), f["masked"], LABEL_WORDS[f["label"]]), "",
                "- Severity: %s" % policy.severity(f["kind"], value),
                "- Law: %s" % policy.law_line(f["kind"], value),
                "- Why this label: %s (confidence %.2f)" % (f.get("classify_reason", ""),
                                                            f.get("confidence", 0)),
                "- Hash: %s" % f["hash"], "- Found in:"]
        out += [_loc(l) for l in f.get("locations", [])]
        out += ["", "What to do: %s" % policy.ACTION[f["kind"]], ""]
        if f["label"] == "not_sure":
            out += ["A person needs to look at this one. Nothing is changed until then.", ""]
    return "\n".join(out)
