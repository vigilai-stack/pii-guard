# Sangeeta Sinha | VigilAI Solutions LLC
"""Decide what each valid candidate is: real leak, test data,
example, placeholder, or not sure.

Three classifiers share one interface, classify(cands) -> list of
(label, confidence, reason):

* RulesClassifier: fixed word and path rules, no model. This is the
  fallback when SIE is not configured, and the "no SIE" row of the
  ablation.
* SIEClassifier: SIE zero-shot classification of the masked context,
  blended with a nearest-neighbour vote over SIE embeddings of
  labelled development examples. Its two settings (blend weight and
  "not sure" margin) are tuned on the development split only.
* HybridClassifier: the SIE probabilities nudged by the rules.

Identity numbers are masked to their kind before any text leaves this
process, so the model never sees a real value and cannot key on it.
"""

import json
import math
import os
import re

from . import patterns, sie as sie_mod

LABELS = ("real_leak", "test_data", "example", "placeholder")
ALL_LABELS = LABELS + ("not_sure",)

MODEL_PATH = os.path.join(os.path.dirname(__file__), "data", "sie_model.json")

# --------------------------------------------------------------- masking
_LONG_DIGITS = re.compile(r"\d{8,}")


def mask_text(text):
    """Replace every identity-shaped value with <KIND>, valid or not,
    and any other run of 8+ digits with <NUMBER>."""
    found = patterns.find_candidates(text or "", "")
    out, last = [], 0
    for cand in sorted(found, key=lambda c: c["span"][0]):
        start, end = cand["span"]
        if start < last:
            continue
        out.append(text[last:start])
        out.append("<%s>" % cand["kind"].upper())
        last = end
    out.append(text[last:])
    return _LONG_DIGITS.sub("<NUMBER>", "".join(out))


def context_text(cand):
    return "File: %s\n%s" % (cand.get("file", ""),
                             mask_text(cand.get("context", ""))[:900])


# ----------------------------------------------------------------- rules
_TEST_PATH = re.compile(r"(^|/)(tests?|spec|specs|__tests__|fixtures?|mocks?|"
                        r"src/test)(/|$)|(^|/)test_[^/]*$|_test\.[a-z]+$|"
                        r"\.(spec|test)\.[a-z]+$|Test\.java$", re.I)
_DOC_PATH = re.compile(r"\.(md|rst|adoc)$|(^|/)docs?/", re.I)
_TEST_WORDS = ("test", "fixture", "mock", "dummy", "fake")
_EXAMPLE_WORDS = ("example", "e.g.", "for instance", "sample", "format")
_PLACEHOLDER_WORDS = ("placeholder", "replace", "changeme", "todo", "your_",
                      "xxxx", "tbd")
_REAL_FILE = (".env", ".cfg", ".ini", ".conf", ".log", ".sql", ".properties",
              ".yml", ".yaml", ".csv")
_LABEL_WORDS = ("aadhaar", "aadhar", "uid", "pan", "gstin", "upi", "vpa", "kyc",
                "mobile", "phone", "contact", "customer", "citizen", "payee",
                "vendor", "beneficiary", "owner", "applicant")


class RulesClassifier:
    name = "rules"

    def classify_one(self, cand):
        path = (cand.get("file") or "")
        # Drop the <KIND> tokens left by masking, so "<PAN>" itself never
        # counts as the word "pan" next to the value.
        ctx = re.sub(r"<[A-Z]+>", " ", mask_text(cand.get("context") or "")).lower()
        if cand.get("kind") == "upi" and "unknown bank handle" in cand.get("reason", ""):
            return ("not_sure", 0.5, "UPI handle is not a known bank handle")
        hit = [w for w in _PLACEHOLDER_WORDS if w in ctx]
        if hit:
            return ("placeholder", 0.8, "placeholder words nearby: " + ", ".join(hit[:2]))
        hit = [w for w in _TEST_WORDS if w in ctx]
        if hit or _TEST_PATH.search(path):
            return ("test_data", 0.8, "test signals: " + ", ".join(hit[:2] or ["test path"]))
        hit = [w for w in _EXAMPLE_WORDS if w in ctx]
        if hit or _DOC_PATH.search(path):
            return ("example", 0.75, "example signals: " + ", ".join(hit[:2] or ["docs path"]))
        hit = [w for w in _LABEL_WORDS if re.search(r"(?<![a-z])" + w, ctx)]
        if hit:
            return ("real_leak", 0.85, "value is named as an identity field: " + ", ".join(hit[:2]))
        if path.lower().endswith(_REAL_FILE):
            return ("real_leak", 0.8, "value passes the checks in a config, data or log file")
        return ("not_sure", 0.5, "no test, example or production signal nearby")

    def classify(self, cands):
        return [self.classify_one(c) for c in cands]


# ------------------------------------------------------------------- SIE
ZS_LABELS = {
    "real_leak": "real personal identity number of a customer or citizen in "
                 "production code, configuration, data export or application logs",
    "test_data": "made-up identity number used as input in an automated unit "
                 "test or test fixture",
    "example": "documentation or code comment explaining what the number "
               "format looks like",
    "placeholder": "dummy default value that is meant to be replaced before use",
}


def _norm(vec):
    n = math.sqrt(sum(x * x for x in vec)) or 1.0
    return [x / n for x in vec]


def _dot(a, b):
    return sum(x * y for x, y in zip(a, b))


def _embed_texts(client, texts):
    model = client.model("embed")
    prefix = "query: " if "e5" in model.lower() else ""
    return [_norm(v) for v in client.embed([prefix + t for t in texts])]


class SIEClassifier:
    name = "sie"

    def __init__(self, client=None, params=None, bank=None):
        self.client = client or sie_mod.SIEClient()
        self.params = {"alpha": 0.5, "margin": 0.1, "k": 7}
        self.params.update(params or {})
        self.bank = bank or []            # [{"text", "label", "vec"}]

    @classmethod
    def load(cls, client=None, path=MODEL_PATH):
        client = client or sie_mod.SIEClient()
        if not os.path.exists(path):
            return cls(client)
        with open(path) as handle:
            saved = json.load(handle)
        bank = saved.get("bank", [])
        if bank and saved.get("embed_model") != client.model("embed"):
            vecs = _embed_texts(client, [b["text"] for b in bank])
            for b, v in zip(bank, vecs):
                b["vec"] = v
        return cls(client, saved.get("params"), bank)

    def save(self, path=MODEL_PATH, extra=None):
        data = {"params": self.params, "embed_model": self.client.model("embed"),
                "classify_model": self.client.model("classify"),
                "bank": self.bank}
        data.update(extra or {})
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as handle:
            json.dump(data, handle)

    # raw signals, cached so tuning re-uses them
    def signals(self, cands):
        texts = [context_text(c) for c in cands]
        zs = self.client.classify(texts, [ZS_LABELS[l] for l in LABELS])
        zs = [[s[ZS_LABELS[l]] for l in LABELS] for s in zs]
        zs = [[x / (sum(row) or 1.0) for x in row] for row in zs]
        vecs = _embed_texts(self.client, texts) if self.bank else [None] * len(texts)
        return texts, zs, vecs

    def knn(self, vec, exclude_text=None):
        if not self.bank or vec is None:
            return None
        sims = sorted(((_dot(vec, b["vec"]), b["label"]) for b in self.bank
                       if b["text"] != exclude_text), reverse=True)[:self.params["k"]]
        votes = {l: 0.0 for l in LABELS}
        for sim, lab in sims:
            votes[lab] += max(sim, 0.0)
        total = sum(votes.values()) or 1.0
        return [votes[l] / total for l in LABELS]

    def combine(self, zs, knn):
        a = self.params["alpha"] if knn is not None else 1.0
        knn = knn or [0.0] * len(LABELS)
        return [a * z + (1 - a) * k for z, k in zip(zs, knn)]

    def decide(self, probs, why="SIE"):
        order = sorted(range(len(LABELS)), key=lambda i: -probs[i])
        best, second = probs[order[0]], probs[order[1]]
        if best - second < self.params["margin"]:
            return ("not_sure", round(best, 3),
                    "%s: %s vs %s too close (%.2f / %.2f)"
                    % (why, LABELS[order[0]], LABELS[order[1]], best, second))
        return (LABELS[order[0]], round(best, 3), "%s: p=%.2f" % (why, best))

    def classify(self, cands):
        if not cands:
            return []
        texts, zs, vecs = self.signals(cands)
        return [self.decide(self.combine(z, self.knn(v))) for z, v in zip(zs, vecs)]


class HybridClassifier(SIEClassifier):
    name = "hybrid"

    def __init__(self, client=None, params=None, bank=None):
        super().__init__(client, params, bank)
        self.params.setdefault("rule_weight", 0.3)
        self.rules = RulesClassifier()

    def mix(self, probs, rule_label):
        w = self.params.get("rule_weight", 0.3)
        if rule_label == "not_sure":
            one = [1.0 / len(LABELS)] * len(LABELS)
        else:
            one = [1.0 if l == rule_label else 0.0 for l in LABELS]
        return [(1 - w) * p + w * o for p, o in zip(probs, one)]

    def classify(self, cands):
        if not cands:
            return []
        texts, zs, vecs = self.signals(cands)
        rules = self.rules.classify(cands)
        return [self.decide(self.mix(self.combine(z, self.knn(v)), r[0]), "SIE+rules")
                for z, v, r in zip(zs, vecs, rules)]


# ------------------------------------------------------------- pipeline
def pick_classifier(mode="auto", client=None):
    """auto: hybrid when SIE is configured, else rules (and say so)."""
    client = client or sie_mod.SIEClient()
    if mode == "rules" or (mode == "auto" and not client.available):
        return RulesClassifier()
    if not client.available:
        raise sie_mod.SIEUnavailable(client.cfg["note"])
    saved = SIEClassifier.load(client)
    cls = HybridClassifier if mode in ("auto", "hybrid") else SIEClassifier
    params = dict(saved.params)
    if cls is HybridClassifier and os.path.exists(MODEL_PATH):
        with open(MODEL_PATH) as handle:
            params.update(json.load(handle).get("hybrid_params", {}))
    return cls(client, params, saved.bank)


def classify_candidates(candidates, mode="auto", client=None):
    """Drop candidates that fail the deterministic checks, classify the
    rest, and cluster by value hash. Returns (findings, backend, stats).
    If SIE fails mid-run in auto mode, the rules take over and the
    backend says so."""
    valid = [c for c in candidates if c.get("valid")]
    client = client or sie_mod.SIEClient()
    try:
        clf = pick_classifier(mode, client)
    except sie_mod.SIEUnavailable as exc:
        if mode != "auto":
            raise
        clf = RulesClassifier()
        client.cfg = dict(client.cfg, note="SIE failed (%s); fell back to rules" % exc)
    backend = clf.name if clf.name == "rules" else "%s (%s)" % (clf.name, client.mode)
    note = client.cfg["note"] if (not client.available or clf.name == "rules") else ""
    try:
        results = clf.classify(valid)
    except sie_mod.SIEUnavailable as exc:
        if mode != "auto":
            raise
        results = RulesClassifier().classify(valid)
        backend, note = "rules", "SIE failed (%s); fell back to rules" % exc
    findings = []
    for cand, (label, conf, reason) in zip(valid, results):
        item = dict(cand)
        item.update(label=label, confidence=conf, classify_reason=reason, backend=backend)
        item["locations"] = [{"file": cand.get("file", ""), "line": cand.get("line", 0),
                              "origin": cand.get("origin", "tree"),
                              "commit": cand.get("commit", "")}]
        findings.append(item)
    order = {"real_leak": 0, "not_sure": 1, "test_data": 2, "example": 3, "placeholder": 4}
    clustered = {}
    for item in findings:
        first = clustered.get(item["hash"])
        if first is None:
            clustered[item["hash"]] = item
            continue
        first["locations"].extend(item["locations"])
        if order[item["label"]] < order[first["label"]]:
            for k in ("label", "confidence", "classify_reason"):
                first[k] = item[k]
    out = list(clustered.values())
    stats = {"candidates": len(candidates), "cleared_by_checks": len(candidates) - len(valid),
             "classified": len(valid), "backend": backend, "note": note,
             "labels": {l: sum(1 for f in out if f["label"] == l) for l in ALL_LABELS}}
    return out, backend, stats
