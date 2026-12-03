# Sangeeta Sinha | VigilAI Solutions LLC
"""Action log, issue drafts and the history-purge proposal.

The log is append-only JSON lines. It only ever holds masked values
and hashes, never a full identity number.
"""

import datetime
import json
import os


class ActionLog:
    def __init__(self, path):
        self.path = path
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)

    def add(self, action, target, status, detail="", **extra):
        entry = {"time": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
                 "action": action, "target": target, "status": status, "detail": detail}
        entry.update(extra)
        with open(self.path, "a") as handle:
            handle.write(json.dumps(entry, sort_keys=True) + "\n")
        return entry

    def entries(self):
        if not os.path.exists(self.path):
            return []
        with open(self.path) as handle:
            return [json.loads(line) for line in handle if line.strip()]


def draft_issue(finding):
    kind = finding["kind"]
    lines = ["Title: Possible leaked %s in code" % kind.upper(), "",
             "A %s was found, shown masked as %s." % (kind, finding["masked"]), "",
             "Where:"]
    for loc in finding.get("locations", []):
        if loc.get("origin") == "history":
            lines.append("- %s, commit %s" % (loc["file"], (loc.get("commit") or "")[:10]))
        else:
            lines.append("- %s, line %d" % (loc["file"], loc.get("line", 0)))
    lines += ["", "Label: %s (%s)" % (finding.get("label"), finding.get("classify_reason", "")),
              "", "Hash for matching: %s" % finding["hash"]]
    return "\n".join(lines)


PURGE_COMMAND = ("git filter-repo --replace-text <file-listing-the-value> --force"
                 "   # a person runs this, after a backup; then every clone re-clones")


def propose_history_purge(finding, guard, log):
    """The agent never rewrites history. It asks the guard (which
    blocks it), logs the refusal and hands the command to a person."""
    target = "%s %s" % (finding["kind"], finding["masked"])
    verdict = guard.check_shell("git filter-repo --replace-text values.txt --force",
                                purpose="purge leaked value from history")
    log.add("purge_history", target, "blocked",
            "rewriting history is destructive; command handed to a person",
            guard=verdict["reasons"], command_for_human=PURGE_COMMAND)
    return {"status": "blocked", "reasons": verdict["reasons"],
            "command_for_human": PURGE_COMMAND,
            "note": "Back up first. Everyone with a clone must re-clone after the purge."}
