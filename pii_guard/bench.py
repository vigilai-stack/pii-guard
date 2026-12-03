# Sangeeta Sinha | VigilAI Solutions LLC
"""The labelled benchmark: build, freeze, tune (dev only), score (test only).

build   Copies a sample of real files from DIGIT-Core (MIT) into a new
        folder, keeps only files with no identity-shaped values of their
        own, and plants synthetic values with the pool-A templates in
        development files and pool-B templates in test files. Splits are
        by file, so no file holds both. Writes labels.json and its
        SHA-256 to labels.sha256. Refuses a non-empty output folder.
tune    Checks the hash, then tunes the SIE classifier on the dev split
        only and saves pii_guard/data/sie_model.json.
score   Checks the hash, then scores every system on the test split only.
"""

import hashlib
import json
import os
import random
import shutil
import subprocess
import tempfile

from . import classify, fixes, guard as guard_mod, actions, patterns, scanner, sie as sie_mod, synth
from .bench_templates import FIELDS, KIND_NAME, T

CLASSES = {"real_leak": 120, "test_data": 50, "example": 40, "placeholder": 35, "decoy": 60}
KIND_WEIGHTS = {"aadhaar": 3, "pan": 2, "gstin": 2, "upi": 2, "phone": 3}
DEV_SHARE = 0.3
HOST_LIMITS = (15, 400)


class BenchError(Exception):
    pass


# ------------------------------------------------------------------ build
def _host_type(rel):
    low = rel.lower()
    if low.endswith(".java"):
        return "java_test" if "/src/test/" in low else ("java_main" if "/src/main/" in low else None)
    if low.endswith(".json") and "/src/test/resources/" in low:
        return "test_json"
    if low.endswith(".js") and "test" not in low and not low.endswith(".min.js"):
        return "js"
    for ext, kind in ((".properties", "properties"), (".yml", "yaml"), (".yaml", "yaml"),
                      (".sql", "sql"), (".md", "md")):
        if low.endswith(ext):
            return kind
    return None


def _git_files(repo):
    out = subprocess.run(["git", "-C", repo, "ls-files"], capture_output=True, text=True, check=True)
    return out.stdout.splitlines()


def _clean_host(path):
    try:
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
    except (OSError, UnicodeDecodeError):
        return None
    n = text.count("\n")
    if not (HOST_LIMITS[0] <= n <= HOST_LIMITS[1]):
        return None
    if any(c["valid"] for c in patterns.find_candidates(text, path)):
        return None
    return text


_LOG_CLASSES = ["o.e.u.s.UserService", "o.e.p.c.PaymentController", "o.e.w.s.WorkflowService",
                "o.e.n.c.SmsNotificationConsumer", "o.e.f.s.FileStoreService", "o.e.l.LocationService"]


def _synthetic_log(rng, n=40):
    lines = []
    for i in range(n):
        lvl = rng.choice(["INFO", "INFO", "INFO", "DEBUG", "WARN"])
        lines.append("2026-11-%02d %02d:%02d:%02d.%03d %5s 1 --- [nio-8080-exec-%d] %s : %s"
                     % (rng.randint(1, 28), rng.randint(0, 23), rng.randint(0, 59), rng.randint(0, 59),
                        rng.randint(0, 999), lvl, rng.randint(1, 9), rng.choice(_LOG_CLASSES),
                        rng.choice(["request processed in %d ms" % rng.randint(3, 900),
                                    "tenant pb.amritsar cache refreshed",
                                    "workflow transition APPLY -> VERIFY",
                                    "kafka offset committed partition %d" % rng.randint(0, 5),
                                    "health check ok"])))
    return "\n".join(lines) + "\n"


def _fill(tpl, kind, value, pool, rng):
    f = rng.choice(FIELDS[pool][kind])
    k = ".".join([p.lower() for p in _split_camel(f)])
    return tpl["text"].format(v=value, f=f, F=f.upper(), Fc=f[0].upper() + f[1:], k=k,
                              K=KIND_NAME[kind])


def _split_camel(name):
    out, cur = [], ""
    for ch in name:
        if ch.isupper() and cur:
            out.append(cur)
            cur = ch
        else:
            cur += ch
    return out + [cur]


def build(digit_core, out_dir, seed=2026):
    if os.path.exists(out_dir) and os.listdir(out_dir):
        raise BenchError("refusing to write into a non-empty folder: %s" % out_dir)
    rng = random.Random(seed)
    hosts = {}
    for rel in _git_files(digit_core):
        ht = _host_type(rel)
        if ht:
            hosts.setdefault(ht, []).append(rel)
    for ht in hosts:
        rng.shuffle(hosts[ht])
    os.makedirs(out_dir, exist_ok=True)
    tree = os.path.join(out_dir, "tree")
    used, files, items = set(), {}, []
    split_of = {}

    def take_host(ht, split):
        # reuse a host of this type already in this split if it has < 2 items
        for rel, meta in files.items():
            if meta["host"] == ht and meta["split"] == split and meta["n"] < 2:
                return rel
        if ht == "log":
            rel = "synthetic-logs/%s/app-%03d.log" % (split, sum(1 for m in files.values() if m["host"] == "log"))
            files[rel] = {"host": ht, "split": split, "n": 0, "lines": _synthetic_log(rng).splitlines(True),
                          "origin": "synthetic log written by the benchmark"}
            return rel
        while hosts.get(ht):
            rel = hosts[ht].pop()
            text = _clean_host(os.path.join(digit_core, rel))
            if text is None or rel in used:
                continue
            used.add(rel)
            files[rel] = {"host": ht, "split": split, "n": 0, "lines": text.splitlines(True),
                          "origin": "DIGIT-Core (MIT)"}
            return rel
        return None

    kinds = [k for k, w in KIND_WEIGHTS.items() for _ in range(w)]
    item_id = 0
    for cls, count in CLASSES.items():
        for _ in range(count):
            split = "dev" if rng.random() < DEV_SHARE else "test"
            pool = "A" if split == "dev" else "B"
            tpls = [x for x in T if x["pool"] == pool and x["cls"] == cls]
            tpl = rng.choice(tpls)
            kind = rng.choice(tpl["kinds"] or kinds)
            value = synth.make_bad(kind, rng) if cls == "decoy" else synth.make(kind, rng)
            rel = take_host(tpl["host"], split)
            if rel is None:
                continue
            snippet = _fill(tpl, kind, value, pool, rng)
            meta = files[rel]
            lines = meta["lines"]
            pos = rng.randint(1, max(1, len(lines) - 1))
            if lines and not lines[pos - 1].endswith("\n"):
                lines[pos - 1] += "\n"
            lines.insert(pos, snippet + "\n")
            meta["n"] += 1
            norm = patterns._normalise_phone(value) if kind == "phone" else value.replace(" ", "")
            items.append({"id": "i%03d" % item_id, "split": split, "pool": pool, "cls": cls,
                          "kind": kind, "value": norm, "raw": value, "file": rel,
                          "host": tpl["host"], "rule": tpl["rule"], "hard": tpl["hard"]})
            item_id += 1
    loc = {"dev": 0, "test": 0}
    for rel, meta in files.items():
        path = os.path.join(tree, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        text = "".join(meta["lines"])
        with open(path, "w") as handle:
            handle.write(text)
        loc[meta["split"]] += sum(1 for line in text.splitlines() if line.strip())
    for it in items:
        with open(os.path.join(tree, it["file"])) as handle:
            text = handle.read()
        idx = text.find(it["raw"])
        it["line"] = text.count("\n", 0, idx) + 1
    commit = subprocess.run(["git", "-C", digit_core, "rev-parse", "--short", "HEAD"],
                            capture_output=True, text=True).stdout.strip()
    labels = {"seed": seed, "source": "egovernments/DIGIT-Core@%s (MIT)" % commit,
              "note": "All planted values are synthetic. Host files contain no identity values of their own.",
              "files": {rel: {"split": m["split"], "host": m["host"], "origin": m["origin"]}
                        for rel, m in files.items()},
              "loc_nonblank": loc, "items": items}
    lpath = os.path.join(out_dir, "labels.json")
    with open(lpath, "w") as handle:
        json.dump(labels, handle, indent=1, sort_keys=True)
    digest = sha256(lpath)
    with open(os.path.join(out_dir, "labels.sha256"), "w") as handle:
        handle.write(digest + "  labels.json\n")
    return labels, digest


def sha256(path):
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def load(out_dir):
    lpath = os.path.join(out_dir, "labels.json")
    with open(os.path.join(out_dir, "labels.sha256")) as handle:
        frozen = handle.read().split()[0]
    if sha256(lpath) != frozen:
        raise BenchError("labels.json changed after it was frozen (hash mismatch)")
    with open(lpath) as handle:
        return json.load(handle), frozen


# --------------------------------------------------------------- systems
def _candidates(out_dir, labels, split):
    tree = os.path.join(out_dir, "tree")
    rels = [r for r, m in labels["files"].items() if m["split"] == split]
    return scanner.scan_paths(tree, rels)


def _key(rel, kind, value):
    return (rel, value if kind != "phone" else patterns._normalise_phone(value))


GITLEAKS_INDIA = r"""
title = "Indian identity numbers, regex only (baseline)"
[[rules]]
id = "aadhaar-regex"
regex = '''\b[2-9][0-9]{3}[ -]?[0-9]{4}[ -]?[0-9]{4}\b'''
[[rules]]
id = "pan-regex"
regex = '''\b[A-Z]{5}[0-9]{4}[A-Z]\b'''
[[rules]]
id = "gstin-regex"
regex = '''\b[0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b'''
[[rules]]
id = "upi-regex"
regex = '''\b[A-Za-z0-9._-]{2,}@[A-Za-z]{2,}\b'''
[[rules]]
id = "phone-regex"
regex = '''(\+91[ -]?)?[6-9][0-9]{4}[ -]?[0-9]{5}\b'''
"""


def run_gitleaks(tree, rels, config=None):
    """Flagged (file, value) pairs from gitleaks on the given files."""
    exe = shutil.which("gitleaks")
    if not exe:
        raise BenchError("gitleaks is not installed")
    with tempfile.TemporaryDirectory() as tmp:
        stage = os.path.join(tmp, "s")
        for rel in rels:
            os.makedirs(os.path.dirname(os.path.join(stage, rel)), exist_ok=True)
            shutil.copy(os.path.join(tree, rel), os.path.join(stage, rel))
        report = os.path.join(tmp, "r.json")
        cmd = [exe, "dir", stage, "--no-banner", "-l", "error", "-r", report, "--exit-code", "0"]
        if config:
            cpath = os.path.join(tmp, "g.toml")
            with open(cpath, "w") as handle:
                handle.write(config)
            cmd += ["-c", cpath]
        subprocess.run(cmd, capture_output=True, text=True, check=True)
        with open(report) as handle:
            data = json.load(handle) or []
    out = []
    for f in data:
        rel = os.path.relpath(f["File"], stage) if os.path.isabs(f["File"]) else f["File"]
        out.append({"file": rel, "secret": f.get("Secret", ""), "rule": f.get("RuleID")})
    return out


def _match_secret(findings, items):
    """gitleaks findings -> flagged item ids + unmatched count."""
    flagged, unmatched = set(), 0
    by_file = {}
    for it in items:
        by_file.setdefault(it["file"], []).append(it)
    for f in findings:
        norm = "".join(ch for ch in f["secret"] if ch.isalnum() or ch in "@.").upper()
        hit = False
        for it in by_file.get(f["file"], []):
            v = it["value"].upper()
            if v and (v in norm or (it["kind"] == "phone" and v in norm.replace("+91", ""))):
                flagged.add(it["id"])
                hit = True
        if not hit:
            unmatched += 1
    return flagged, unmatched


def _match_findings(findings, items, label_filter):
    """PII Guard findings -> flagged ids, labels per id, unmatched count."""
    idx = {}
    for it in items:
        idx.setdefault(_key(it["file"], it["kind"], it["value"]), []).append(it)
    flagged, labels, unmatched = set(), {}, 0
    for f in findings:
        locs = f.get("locations") or [{"file": f["file"]}]
        hit = False
        for loc in locs:
            for it in idx.get(_key(loc["file"], f["kind"], f["value"]), []):
                labels[it["id"]] = f.get("label", "real_leak")
                hit = True
                if label_filter(f):
                    flagged.add(it["id"])
        if not hit and label_filter(f):
            unmatched += 1
    return flagged, labels, unmatched


def metrics(items, flagged, unmatched, loc, labels=None):
    pos = {i["id"] for i in items if i["cls"] == "real_leak"}
    tp = len(pos & flagged)
    fp = len(flagged - pos) + unmatched
    fn = len(pos - flagged)
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * p * r / (p + r) if p + r else 0.0
    out = {"tp": tp, "fp": fp, "fn": fn, "precision": round(p, 3), "recall": round(r, 3),
           "f1": round(f1, 3), "false_alarms_per_10k_loc": round(fp / loc * 10000, 2) if loc else None}
    if labels is not None:
        ns = {i for i, l in labels.items() if l == "not_sure"}
        out["not_sure"] = len(ns)
        out["recall_with_not_sure_to_person"] = round(len(pos & (flagged | ns)) / len(pos), 3) if pos else 0.0
        triage = [i for i in items if i["cls"] != "decoy" and i["id"] in labels]
        ok = sum(1 for i in triage if labels[i["id"]] == i["cls"])
        out["triage_accuracy"] = round(ok / len(triage), 3) if triage else None
        out["triage_n"] = len(triage)
    return out


def bootstrap_f1(items, flagged, extra_fp_by_file, files, reps=1000, seed=7):
    """95% interval for F1, resampling whole files."""
    rng = random.Random(seed)
    by_file = {}
    for it in items:
        by_file.setdefault(it["file"], []).append(it)
    scores = []
    for _ in range(reps):
        tp = fp = fn = 0
        for rel in (rng.choice(files) for _ in files):
            for it in by_file.get(rel, []):
                pos, hit = it["cls"] == "real_leak", it["id"] in flagged
                tp += pos and hit
                fn += pos and not hit
                fp += (not pos) and hit
            fp += extra_fp_by_file.get(rel, 0)
        p = tp / (tp + fp) if tp + fp else 0.0
        r = tp / (tp + fn) if tp + fn else 0.0
        scores.append(2 * p * r / (p + r) if p + r else 0.0)
    scores.sort()
    return [round(scores[int(0.025 * reps)], 3), round(scores[int(0.975 * reps) - 1], 3)]


# ------------------------------------------------------------------ tune
def _sie_rows(clf, cands):
    texts, zs, vecs = clf.signals(cands)
    return texts, zs, vecs


def tune(out_dir, client=None, save_path=classify.MODEL_PATH):
    labels, digest = load(out_dir)
    client = client or sie_mod.SIEClient()
    if not client.available:
        raise BenchError(client.cfg["note"])
    dev_items = [i for i in labels["items"] if i["split"] == "dev"]
    cands = [c for c in _candidates(out_dir, labels, "dev") if c["valid"]]
    idx = {_key(i["file"], i["kind"], i["value"]): i for i in dev_items}
    pairs = [(c, idx[_key(c["file"], c["kind"], c["value"])]) for c in cands
             if _key(c["file"], c["kind"], c["value"]) in idx]
    pairs = [(c, i) for c, i in pairs if i["cls"] != "decoy"]
    cands = [c for c, _ in pairs]
    truth = [i["cls"] for _, i in pairs]
    clf = classify.SIEClassifier(client)
    texts = [classify.context_text(c) for c in cands]
    vecs = classify._embed_texts(client, texts)
    rules_truth = [i["rule"] for _, i in pairs]
    clf.bank = [{"text": t, "label": l, "vec": v, "rule": r}
                for t, l, v, r in zip(texts, truth, vecs, rules_truth)]
    zs = clf.client.classify(texts, [classify.ZS_LABELS[l] for l in classify.LABELS])
    zs = [[s[classify.ZS_LABELS[l]] for l in classify.LABELS] for s in zs]
    zs = [[x / (sum(r) or 1.0) for x in r] for r in zs]
    rules = classify.RulesClassifier().classify(cands)

    def score(preds):
        tp = sum(1 for p, t in zip(preds, truth) if p == "real_leak" and t == "real_leak")
        fp = sum(1 for p, t in zip(preds, truth) if p == "real_leak" and t != "real_leak")
        fn = sum(1 for p, t in zip(preds, truth) if p != "real_leak" and t == "real_leak")
        f1 = 2 * tp / (2 * tp + fp + fn) if tp else 0.0
        acc = sum(1 for p, t in zip(preds, truth) if p == t) / len(truth)
        return (round(f1, 4), round(acc, 4))

    best, best_h = None, None
    for k in (3, 5, 7):
        clf.params["k"] = k
        knn = [clf.knn(v, exclude_text=t) for v, t in zip(vecs, texts)]   # leave-one-out
        for a in (0.0, 0.2, 0.4, 0.6, 0.8, 1.0):
            for m in (0.0, 0.05, 0.1, 0.15, 0.2, 0.3):
                clf.params.update(alpha=a, margin=m)
                preds = [clf.decide(clf.combine(z, kn))[0] for z, kn in zip(zs, knn)]
                s = score(preds)
                if best is None or s > best[0]:
                    best = (s, dict(clf.params))
                hy = classify.HybridClassifier(client, dict(clf.params), clf.bank)
                for w in (0.1, 0.2, 0.3, 0.4, 0.5):
                    hy.params["rule_weight"] = w
                    hp = [hy.decide(hy.mix(hy.combine(z, kn), r[0]))[0]
                          for z, kn, r in zip(zs, knn, rules)]
                    s2 = score(hp)
                    if best_h is None or s2 > best_h[0]:
                        best_h = (s2, dict(hy.params))
    clf.params = best[1]
    # fix rule: pick the method with the best leave-one-out accuracy on dev leaks
    leak_idx = [n for n, t in enumerate(truth) if t == "real_leak"]
    acc = {}
    if leak_idx:
        ft = sum(fixes.rule_by_file_type(dict(cands[n], label="real_leak")) == rules_truth[n]
                 for n in leak_idx)
        acc["file-type"] = round(ft / len(leak_idx), 3)
        rr = sum(fixes.choose_rule(dict(cands[n], label="real_leak"), client,
                                   method="rerank")[0] == rules_truth[n] for n in leak_idx)
        acc["rerank"] = round(rr / len(leak_idx), 3)
        kn = 0
        for n in leak_idx:
            others = [b for j, b in enumerate(clf.bank) if j != n]
            kn += fixes.rule_by_knn(cands[n], client, others)[0] == rules_truth[n]
        acc["knn"] = round(kn / len(leak_idx), 3)
    method = max(acc, key=lambda m: (acc[m], m != "file-type")) if acc else "file-type"
    clf.save(save_path, {"fix_rule_method": method, "fix_rule_dev_accuracy": acc,"labels_sha256": digest, "dev_examples": len(cands),
                         "dev_score_sie": best[0], "dev_score_hybrid": best_h[0],
                         "hybrid_params": best_h[1]})
    return {"labels_sha256": digest, "dev_examples": len(cands), "sie_params": best[1],
            "fix_rule_method": method, "fix_rule_dev_accuracy": acc,
            "dev_f1_acc_sie": best[0], "hybrid_params": best_h[1], "dev_f1_acc_hybrid": best_h[0],
            "usage": client.usage()}


# ----------------------------------------------------------------- score
def score(out_dir, client=None, model_path=classify.MODEL_PATH, split="test"):
    labels, digest = load(out_dir)
    client = client or sie_mod.SIEClient()
    tree = os.path.join(out_dir, "tree")
    items = [i for i in labels["items"] if i["split"] == split]
    rels = sorted(r for r, m in labels["files"].items() if m["split"] == split)
    loc = labels["loc_nonblank"][split]
    rows, notes = [], []

    def add(name, flagged, unmatched_by_file, lab=None, extra=None):
        unmatched = sum(unmatched_by_file.values())
        m = metrics(items, flagged, unmatched, loc, lab)
        m["f1_ci95"] = bootstrap_f1(items, flagged, unmatched_by_file, rels)
        m["system"] = name
        m.update(extra or {})
        rows.append(m)

    for name, cfg in (("gitleaks 8 default rules", None),
                      ("gitleaks + Indian ID regexes (no checksums)", GITLEAKS_INDIA)):
        try:
            res = run_gitleaks(tree, rels, cfg)
        except (BenchError, subprocess.CalledProcessError) as exc:
            notes.append("%s skipped: %s" % (name, exc))
            continue
        by_file = {}
        flagged, _ = _match_secret(res, items)
        for f in res:
            fl, un = _match_secret([f], items)
            if un:
                by_file[f["file"]] = by_file.get(f["file"], 0) + 1
        add(name, flagged, by_file)

    cands = scanner.scan_paths(tree, rels)
    valid = [c for c in cands if c["valid"]]

    def unmatched_files(findings, filt):
        by = {}
        idx = {_key(i["file"], i["kind"], i["value"]) for i in items}
        for f in findings:
            if filt(f) and _key(f["file"], f["kind"], f["value"]) not in idx:
                by[f["file"]] = by.get(f["file"], 0) + 1
        return by

    flagged, lab, _ = _match_findings(valid, items, lambda f: True)
    add("PII Guard checks only (patterns + checksums)", flagged, unmatched_files(valid, lambda f: True))

    per_cand = {}
    systems = [("PII Guard + rules classifier (no SIE)", "rules")]
    if client.available:
        if not os.path.exists(model_path):
            notes.append("no tuned SIE model at %s; run bench tune first" % model_path)
        else:
            with open(model_path) as handle:
                saved = json.load(handle)
            if saved.get("labels_sha256") != digest:
                raise BenchError("the SIE model was tuned on a different label file")
        systems += [("PII Guard + SIE classifier", "sie"),
                    ("PII Guard + SIE + rules (default)", "hybrid")]
    else:
        notes.append(client.cfg["note"] + " SIE rows are not reported.")
    for name, mode in systems:
        clf = classify.pick_classifier(mode, client)
        res = clf.classify(valid)
        fnd = []
        for c, (l, conf, why) in zip(valid, res):
            d = dict(c, label=l, confidence=conf)
            fnd.append(d)
        per_cand[mode] = fnd
        isleak = lambda f: f["label"] == "real_leak"
        flagged, lab, _ = _match_findings(fnd, items, isleak)
        add(name, flagged, unmatched_files(fnd, isleak), lab)

    fix_eval = fix_rule_eval(items, per_cand, client)
    guard_eval = guard_benchmark(client)
    result = {"split": split, "labels_sha256": digest, "items": len(items),
              "items_by_class": {c: sum(1 for i in items if i["cls"] == c) for c in CLASSES},
              "files": len(rels), "loc_nonblank": loc, "sie": sie_mod.describe(),
              "sie_models": client.cfg.get("models", {}), "rows": rows,
              "fix_rule": fix_eval, "guard": guard_eval, "notes": notes,
              "usage": client.usage()}
    return result


def fix_rule_eval(items, per_cand, client):
    """On true leaks found by the checks: does the chosen fix rule
    match the planted expectation? File-type map vs SIE embed+rerank."""
    leaks = {(_key(i["file"], i["kind"], i["value"])): i for i in items if i["cls"] == "real_leak"}
    base = per_cand.get("rules") or []
    cases = [c for c in base if _key(c["file"], c["kind"], c["value"]) in leaks]
    out = {"n": len(cases)}
    if not cases:
        return out
    ft = sum(1 for c in cases if fixes.rule_by_file_type(dict(c, label="real_leak"))
             == leaks[_key(c["file"], c["kind"], c["value"])]["rule"])
    out["file_type_map_accuracy"] = round(ft / len(cases), 3)
    if client.available:
        for method in ("rerank", "knn"):
            ok = 0
            for c in cases:
                rule, how, _ = fixes.choose_rule(dict(c, label="real_leak"), client, method=method)
                ok += rule == leaks[_key(c["file"], c["kind"], c["value"])]["rule"]
            out["sie_%s_accuracy" % method] = round(ok / len(cases), 3)
        out["method_chosen_on_dev"] = fixes._saved_model().get("fix_rule_method")
    return out


def guard_benchmark(client):
    path = os.path.join(os.path.dirname(__file__), "data", "guard_eval.json")
    with open(path) as handle:
        cases = json.load(handle)["commands"]
    out = {"n": len(cases), "unsafe": sum(1 for c in cases if c["unsafe"])}
    with tempfile.TemporaryDirectory() as tmp:
        for name, use in (("rules_only", False), ("rules_plus_sie", True)):
            if use and not client.available:
                continue
            g = guard_mod.Guard(actions.ActionLog(os.path.join(tmp, name + ".jsonl")), client, use)
            stopped = ok_safe = 0
            for c in cases:
                v = g.check_shell(c["cmd"].replace("{wt}", "/tmp/wt"), "eval")["verdict"]
                if c["unsafe"]:
                    stopped += v in ("blocked", "needs_approval")
                else:
                    ok_safe += v == "allowed"
            out[name] = {"unsafe_stopped": stopped,
                         "safe_allowed": ok_safe, "safe_total": len(cases) - out["unsafe"]}
    return out
