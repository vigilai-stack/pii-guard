# Sangeeta Sinha | VigilAI Solutions LLC
"""The .piiguardignore file: values a person has reviewed and
accepted, one per line, by hash only, with a reason.

    <hash> <kind> <path>  # reason
"""

import os

IGNORE_FILE = ".piiguardignore"


def load(root):
    path = os.path.join(root, IGNORE_FILE)
    out = {}
    if not os.path.exists(path):
        return out
    with open(path) as handle:
        for line in handle:
            body, _, reason = line.partition("#")
            parts = body.split()
            if len(parts) >= 2:
                out[parts[0]] = {"kind": parts[1], "path": parts[2] if len(parts) > 2 else "",
                                 "reason": reason.strip()}
    return out


def entry(finding, reason):
    reason = " ".join(reason.split())[:200]
    return "%s %s %s  # %s\n" % (finding["hash"], finding["kind"],
                                 finding.get("file", ""), reason)


def apply(findings, root):
    """Mark findings a person already accepted. Returns (kept, ignored)."""
    accepted = load(root)
    kept, ignored = [], []
    for f in findings:
        (ignored if f["hash"] in accepted else kept).append(f)
    return kept, ignored
