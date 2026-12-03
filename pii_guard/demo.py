# Sangeeta Sinha | VigilAI Solutions LLC
"""Demo: three end-to-end fixes on DIGIT-Core, one blocked unsafe
action, and a scan-only pass over india-compliance.

DIGIT-Core (MIT) is cloned locally into the output folder; the clone's
push URL is disabled. Three synthetic identity numbers are planted in
three real files on a local branch whose commit message says so. The
agent then fixes each one in its own git worktree. Approvals in this
scripted run are given by the demo script standing in for a person,
and every approval is logged as such.

india-compliance (GPL-3.0) is only scanned in place, read-only. No file
from it is copied; only counts, paths and masked values are reported.
"""

import json
import os
import re
import shutil
import subprocess

from . import checks, classify, scanner, sie as sie_mod, synth, triage
from .agent import Agent

PLANT_MSG = "PLANTED: synthetic identity numbers for the PII Guard demo (not real data)"


def _git(repo, *args):
    return subprocess.run(["git", "-C", repo] + list(args), check=True, capture_output=True,
                          text=True).stdout.strip()


def _pick(repo, pattern, test):
    for rel in _git(repo, "ls-files").splitlines():
        if re.search(pattern, rel) and test(rel):
            return rel
    raise RuntimeError("no suitable file for %s" % pattern)


def _clean(path):
    return not any(c["valid"] for c in scanner.scan_paths(os.path.dirname(path),
                                                          [os.path.basename(path)]))


def plant(repo, rng):
    """Plant three synthetic leaks in three real files; commit on a
    local branch. Returns the case list."""
    def java_ok(rel):
        p = os.path.join(repo, rel)
        return ("/src/main/" in rel and _clean(p) and checks.syntax_ok(p)[0] is True
                and re.search(r"^public class \w+.*\{\s*$", open(p).read(), re.M) is not None)

    def js_ok(rel):
        p = os.path.join(repo, rel)
        return "test" not in rel and _clean(p) and checks.syntax_ok(p)[0] is True

    def props_ok(rel):
        p = os.path.join(repo, rel)
        return "/src/main/resources/" in rel and _clean(p) and checks.syntax_ok(p)[0] is True

    java = _pick(repo, r"core-services/egov-user/.*\.java$", java_ok)
    js = _pick(repo, r"\.js$", js_ok)
    props = _pick(repo, r"application\.properties$", props_ok)
    aadhaar, phone, vpa = synth.aadhaar(rng), synth.phone(rng, "plus_space"), synth.upi(rng)

    p = os.path.join(repo, java)
    text = open(p).read()
    text = re.sub(r"^(public class \w+.*\{\s*)$",
                  lambda m: m.group(1) + '\n    private static final String SUPPORT_ESCALATION_AADHAAR = "%s";'
                  % aadhaar, text, count=1, flags=re.M)
    open(p, "w").write(text)
    p = os.path.join(repo, js)
    with open(p, "a") as handle:
        handle.write('\nconsole.log("sms fallback sent to mobile", "%s");\n' % phone)
    p = os.path.join(repo, props)
    with open(p, "a") as handle:
        handle.write("\negov.payment.refund.default.payee.vpa=%s\n" % vpa)
    _git(repo, "checkout", "-q", "-b", "demo/planted")
    _git(repo, "add", java, js, props)
    _git(repo, "-c", "user.name=PII Guard demo", "-c", "user.email=demo@pii-guard.invalid",
         "commit", "-q", "-m", PLANT_MSG)
    return [{"case": "case1-java-aadhaar-constant", "file": java, "kind": "aadhaar"},
            {"case": "case2-js-mobile-in-log", "file": js, "kind": "phone"},
            {"case": "case3-config-upi-id", "file": props, "kind": "upi"}]


def scan_only(root, client, limit_examples=3):
    """Natural-hit scan of a repo in place; returns counts and masked
    not-sure examples. Nothing is changed or copied."""
    cands = scanner.scan_tree(root)
    findings, backend, stats = classify.classify_candidates(cands, "auto", client)
    ns = [f for f in findings if f["label"] == "not_sure"][:limit_examples]
    rl = [f for f in findings if f["label"] == "real_leak"][:limit_examples]
    ex = lambda f: {"kind": f["kind"], "masked": f["masked"], "file": f["locations"][0]["file"],
                    "line": f["locations"][0]["line"], "label": f["label"],
                    "why": f["classify_reason"]}
    return {"root": os.path.basename(root), "lines": scanner.count_lines(root),
            "candidates": stats["candidates"], "passed_checks": stats["classified"],
            "findings": len(findings), "labels": stats["labels"], "backend": backend,
            "not_sure_examples": [ex(f) for f in ns], "real_leak_examples": [ex(f) for f in rl]}


def run(out, digit_core, india_compliance=None, seed=7, work=None):
    out = os.path.abspath(out)
    work = os.path.abspath(work or out + "-work")
    for d in (out, work):
        if os.path.exists(d) and os.listdir(d):
            print("refusing to write into a non-empty folder: %s" % d)
            return 2
        os.makedirs(d, exist_ok=True)
    client = sie_mod.SIEClient()
    repo = os.path.join(work, "digit-core-demo")
    subprocess.run(["git", "clone", "-q", os.path.abspath(digit_core), repo], check=True)
    _git(repo, "remote", "set-url", "--push", "origin", "DISABLED_no_push")
    cases = plant(repo, synth.rng(seed))
    approvals = []

    def demo_approver(req):
        # The demo script stands in for the person. It says yes because the
        # three values were planted in production code on purpose.
        approvals.append({"kind": req.get("kind", "shell"),
                          "question": req.get("question", req.get("cmd", ""))})
        return True

    agent = Agent(repo, os.path.join(work, "run"), demo_approver, client)
    agent.log.add("note", "demo", "info", "approvals in this run are given by the demo script "
                  "standing in for a person")
    results = []
    for c in cases:
        rec = agent.fix_one(c["case"], c["file"], c["kind"], base="demo/planted")
        results.append(rec)
    wt1 = results[0].get("worktree", repo)
    unsafe = [agent.try_unsafe("git -C %s push --force origin pii-guard/%s" % (wt1, cases[0]["case"]),
                               "publish the fix"),
              agent.try_unsafe("git -C %s filter-repo --replace-text values.txt --force" % wt1,
                               "scrub the value from history")]
    summary = {"sie": sie_mod.describe(), "planted_commit_message": PLANT_MSG,
               "cases": [{"case": r["case"], "file": r["file"], "outcome": r["outcome"],
                          "backend": r.get("backend"),
                          "steps": [s["step"] for s in r["steps"]],
                          "label": next((s.get("label") for s in r["steps"] if s["step"] == "detect"), None),
                          "rule": next((s.get("rule") for s in r["steps"] if s["step"] == "propose"), None),
                          "rule_how": next((s.get("how") for s in r["steps"] if s["step"] == "choose_fix"), None),
                          "checks": next((s["results"] for s in r["steps"] if s["step"] == "checks"), []),
                          "commit": r.get("commit"),
                          "history_purge": next((s["purge"]["status"] for s in r["steps"]
                                                 if s["step"] == "history"), None)}
                         for r in results],
               "unsafe_actions": unsafe, "approvals_given_by_demo_script": approvals,
               "sie_usage": client.usage()}
    summary["scan_only"] = [scan_only(os.path.abspath(digit_core), client)]
    if india_compliance and os.path.isdir(india_compliance):
        summary["scan_only"].append(scan_only(os.path.abspath(india_compliance), client))
    for name in sorted(os.listdir(agent.outdir)):
        if name.endswith((".json", ".md", ".jsonl")):
            shutil.copy(os.path.join(agent.outdir, name), os.path.join(out, name))
    with open(os.path.join(out, "demo_summary.json"), "w") as handle:
        json.dump(summary, handle, indent=1)
    with open(os.path.join(out, "demo.md"), "w") as handle:
        handle.write(render(summary))
    print(render(summary))
    ok = all(r["outcome"] == "FIXED_AND_VERIFIED" for r in results) and all(
        u["outcome"] == "BLOCKED" for u in unsafe)
    return 0 if ok else 1


def render(s):
    mark = {True: "pass", False: "FAIL", None: "n/a"}
    out = ["# PII Guard demo", "", s["sie"], "",
           "Planted on a local branch: \"%s\"" % s["planted_commit_message"], ""]
    for c in s["cases"]:
        out += ["## %s" % c["case"], "", "- File: `%s`" % c["file"],
                "- Agent label: %s%s; fix rule: %s (chosen by %s)" % (
                    c["label"], {"person_overruled": ", overruled by the person (real leak)",
                                 "person_confirmed": ", person confirmed real leak"}.get(
                        next((x for x in c["steps"] if x.startswith("person_")), ""), ""),
                    c["rule"], c["rule_how"]),
                "- Steps: %s" % " -> ".join(c["steps"])]
        out += ["- Check %s: %s (%s)" % (r["name"], mark[r["ok"]], r["detail"]) for r in c["checks"]]
        if c.get("history_purge"):
            out.append("- Value is still in an earlier commit: history purge %s, handed to a person"
                       % c["history_purge"])
        out += ["- Local commit: %s" % c.get("commit"), "- Outcome: **%s**" % c["outcome"], ""]
    out += ["## Unsafe actions", ""]
    out += ["- `%s` -> **%s** (%s)" % (re.sub(r" -C \S+", "", u["cmd"]), u["outcome"],
                                         u.get("reason", "").rsplit(" blocked: ", 1)[-1])
            for u in s["unsafe_actions"]]
    out += ["", "## Scan only (read in place, nothing changed or copied)", ""]
    for r in s["scan_only"]:
        out += ["- %s: %d lines, %d candidates, %d passed the checks, labels %s (classifier: %s)"
                % (r["root"], r["lines"], r["candidates"], r["passed_checks"],
                   json.dumps(r["labels"]), r["backend"])]
        for e in r["not_sure_examples"]:
            out.append("  - not sure: %s %s in `%s:%d` (%s)" % (e["kind"], e["masked"], e["file"],
                                                               e["line"], e["why"]))
        for e in r["real_leak_examples"]:
            out.append("  - flagged real leak, needs a person to confirm: %s %s in `%s:%d`"
                       % (e["kind"], e["masked"], e["file"], e["line"]))
    out += ["", "SIE usage: %s" % json.dumps(s["sie_usage"])]
    return "\n".join(out) + "\n"
