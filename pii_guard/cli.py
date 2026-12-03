# Sangeeta Sinha | VigilAI Solutions LLC
"""Command line for PII Guard.

  pii-guard scan PATH [--history] [--staged] [--mode auto|rules|sie|hybrid]
                      [--json] [--fail-on real_leak|not_sure|none] [--report FILE]
  pii-guard fix REPO --file REL [--kind KIND] [--out DIR] [--approve]
  pii-guard guard-check "COMMAND"
  pii-guard sie-status
  pii-guard bench build|tune|score ...
  pii-guard demo [--out DIR]
  pii-guard serve [--host 127.0.0.1] [--port 8000]

Exit codes for scan: 0 clean, 1 findings at or above --fail-on, 2 error.
"""

import argparse
import fnmatch
import json
import os
import sys

from . import __version__, bench, classify, guard as guard_mod, actions, ignore, scanner, sie, triage


def _public(f):
    return {k: v for k, v in f.items() if k not in ("value", "span", "context", "source")}


def cmd_scan(a):
    root = os.path.abspath(a.path)
    if a.staged:
        cands = scanner.scan_paths(root, scanner.staged_files(root))
    elif os.path.isfile(root):
        cands = scanner.scan_paths(os.path.dirname(root), [os.path.basename(root)])
        root = os.path.dirname(root)
    else:
        cands = scanner.scan_tree(root)
    if a.history:
        cands += scanner.scan_git_history(root)
    if a.exclude:
        cands = [c for c in cands if not any(fnmatch.fnmatch(c["file"], g) for g in a.exclude)]
    findings, backend, stats = classify.classify_candidates(cands, a.mode)
    findings, ignored = ignore.apply(findings, root)
    print(sie.describe(), file=sys.stderr)
    if stats.get("note"):
        print("note: " + stats["note"], file=sys.stderr)
    if a.report:
        with open(a.report, "w") as handle:
            handle.write(triage.build_report(findings, os.path.basename(root), stats, ignored))
    if a.json:
        print(json.dumps({"backend": backend, "stats": stats, "ignored": len(ignored),
                          "findings": [_public(f) for f in findings]}, indent=1))
    else:
        for f in sorted(findings, key=lambda x: triage.ORDER.get(x["label"], 9)):
            loc = f["locations"][0]
            print("%-11s %-8s %-18s %s:%s  (%s)" % (f["label"], f["kind"], f["masked"], loc["file"],
                                                   loc.get("line") or loc.get("commit", "")[:10],
                                                   f["classify_reason"]))
        print("findings: %d (%s), ignored: %d, backend: %s" % (
            len(findings), json.dumps(stats["labels"]), len(ignored), backend), file=sys.stderr)
    levels = {"real_leak": {"real_leak"}, "not_sure": {"real_leak", "not_sure"}, "none": set()}
    return 1 if any(f["label"] in levels[a.fail_on] for f in findings) else 0


def _approver(auto):
    def ask(req):
        if auto:
            if req.get("kind") in ("confirm_label", "override_label"):
                # --approve covers changes, not labels: a label question
                # needs a person at the prompt.
                print("left as labelled (--approve does not answer label questions): %s"
                      % req["question"])
                return False
            print("approved (--approve given): %s" % req.get("question", req.get("cmd", "")))
            return True
        if req.get("diff"):
            print(req["diff"])
        ans = input("%s [y/N] " % req.get("question", req.get("cmd", "")))
        return ans.strip().lower() in ("y", "yes")
    return ask


def cmd_fix(a):
    from .agent import Agent
    agent = Agent(a.repo, a.out, _approver(a.approve))
    rec = agent.fix_one(a.case or "fix-" + os.path.basename(a.file).replace(".", "-"), a.file, a.kind)
    print(json.dumps({k: rec[k] for k in ("case", "outcome", "worktree") if k in rec}, indent=1))
    return 0 if rec["outcome"] in ("FIXED_AND_VERIFIED", "ESCALATED_NOT_SURE", "NO_CHANGE") else 1


def cmd_guard(a):
    g = guard_mod.Guard(actions.ActionLog(a.log))
    v = g.check_shell(a.command, "manual check")
    print(json.dumps(v, indent=1))
    return 0 if v["verdict"] == "allowed" else 1


def cmd_sie(a):
    cfg = sie.config()
    print(sie.describe())
    if cfg["mode"] == "none":
        return 1
    client = sie.SIEClient()
    try:
        served = set(client.list_models())
    except sie.SIEUnavailable as exc:
        print("error: %s" % exc)
        return 2
    ok = True
    for job, model in cfg["models"].items():
        here = model in served
        ok &= here
        print("  %-8s %-48s %s" % (job, model, "available" if here else "NOT SERVED"))
    return 0 if ok else 1


def cmd_bench(a):
    if a.action == "build":
        labels, digest = bench.build(a.digit_core, a.dir, a.seed)
        print("built %d items in %d files; labels frozen sha256 %s"
              % (len(labels["items"]), len(labels["files"]), digest))
    elif a.action == "tune":
        print(json.dumps(bench.tune(a.dir), indent=1))
    else:
        res = bench.score(a.dir)
        if a.out:
            with open(a.out, "w") as handle:
                json.dump(res, handle, indent=1)
        print(bench_table(res))
    return 0


def bench_table(res):
    lines = ["%s | test split: %d items, %d files, %d non-blank lines | labels %s"
             % (res["sie"], res["items"], res["files"], res["loc_nonblank"], res["labels_sha256"][:12]),
             "", "| System | Precision | Recall | F1 (95% CI) | False alarms / 10k lines | Not sure |",
             "|---|---|---|---|---|---|"]
    for r in res["rows"]:
        lines.append("| %s | %.3f | %.3f | %.3f (%.2f-%.2f) | %.1f | %s |" % (
            r["system"], r["precision"], r["recall"], r["f1"], r["f1_ci95"][0], r["f1_ci95"][1],
            r["false_alarms_per_10k_loc"], r.get("not_sure", "-")))
    for n in res.get("notes", []):
        lines.append("note: " + n)
    return "\n".join(lines)


def cmd_demo(a):
    from . import demo
    return demo.run(a.out, a.digit_core, a.india_compliance, work=a.work)


def cmd_serve(a):
    import uvicorn
    from .web import app
    uvicorn.run(app, host=a.host, port=a.port)
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(prog="pii-guard", description="Find and fix leaked Indian IDs.")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan")
    s.add_argument("path")
    s.add_argument("--history", action="store_true")
    s.add_argument("--staged", action="store_true", help="only files staged for commit")
    s.add_argument("--mode", default="auto", choices=["auto", "rules", "sie", "hybrid"])
    s.add_argument("--json", action="store_true")
    s.add_argument("--fail-on", default="real_leak", choices=["real_leak", "not_sure", "none"])
    s.add_argument("--report")
    s.add_argument("--exclude", action="append", default=[],
                   help="glob on the repo-relative path, e.g. 'benchmark/*' (repeatable)")
    s.set_defaults(fn=cmd_scan)
    f = sub.add_parser("fix")
    f.add_argument("repo")
    f.add_argument("--file", required=True)
    f.add_argument("--kind")
    f.add_argument("--case")
    f.add_argument("--out", default="pii-guard-out")
    f.add_argument("--approve", action="store_true",
                   help="I approve every proposed change and local commit in this run")
    f.set_defaults(fn=cmd_fix)
    g = sub.add_parser("guard-check")
    g.add_argument("command")
    g.add_argument("--log", default=os.path.join("pii-guard-out", "action-log.jsonl"))
    g.set_defaults(fn=cmd_guard)
    sub.add_parser("sie-status").set_defaults(fn=cmd_sie)
    b = sub.add_parser("bench")
    b.add_argument("action", choices=["build", "tune", "score"])
    b.add_argument("--dir", default="benchmark")
    b.add_argument("--digit-core", default="../targets/DIGIT-Core")
    b.add_argument("--seed", type=int, default=2026)
    b.add_argument("--out")
    b.set_defaults(fn=cmd_bench)
    d = sub.add_parser("demo")
    d.add_argument("--out", default="outputs/demo")
    d.add_argument("--work", default="work/demo", help="where the local clone and worktrees go")
    d.add_argument("--digit-core", default="../targets/DIGIT-Core")
    d.add_argument("--india-compliance", default="../targets/india-compliance")
    d.set_defaults(fn=cmd_demo)
    w = sub.add_parser("serve")
    w.add_argument("--host", default="127.0.0.1")
    w.add_argument("--port", type=int, default=8000)
    w.set_defaults(fn=cmd_serve)
    a = p.parse_args(argv)
    try:
        return a.fn(a)
    except (bench.BenchError, sie.SIEUnavailable, RuntimeError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
