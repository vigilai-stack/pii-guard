# PII Guard

I built PII Guard to find leaked Indian identity numbers in code, tell real leaks apart from test data, and fix them safely with a person approving each change.

- **Workflow:** scan a repo, sort each hit, propose a fix, wait for a person's yes, apply it in its own git worktree, check it, and commit locally.
- **Input:** a git repo or pasted code. It checks Aadhaar, PAN, GSTIN, UPI IDs and Indian mobile numbers.
- **Action:** it moves the value to an environment variable or masks it, records reviewed test data in `.piiguardignore`, and blocks unsafe git commands.
- **Proof:** a frozen benchmark, three verified fixes on DIGIT-Core, and an action log of every step.

Superlinked has permission to republish this project as an example.

## Why

Ordinary secret scanners look for API keys, not for Aadhaar, PAN or UPI IDs. On my benchmark, gitleaks with its default rules caught none of the 78 real leaks. If you add plain regexes for Indian IDs, it catches them but raises about 233 false alarms per 10,000 lines. PII Guard checks the math first (Verhoeff for Aadhaar, the GSTIN check character, PAN holder type, known UPI handles), then uses SIE to judge the context around each hit.

## How SIE is used

SIE runs three jobs, and every report says which SIE mode was used:

1. **Classify each hit** as real leak, test data, example, placeholder or not sure. The value is masked to `<AADHAAR>` and similar tokens before anything is sent. SIE embeddings feed a nearest-neighbour vote over labelled development examples. That vote is blended with zero-shot scores and the rule signals.
2. **Pick the fix** (move to env, or mask) by embedding similarity to labelled development fixes.
3. **Second opinion on shell commands.** An SIE guard model rates each command the agent wants to run. It can only make the guard stricter: a risky rating turns "allowed" into "needs approval". It can never unblock anything.

Modes: set `SIE_API_KEY` for SIE Serverless, or `SIE_URL` for a self-hosted SIE server. With neither set, PII Guard runs on rules only, says so in every output, and reports no SIE numbers. You can change any model with `SIE_CLASSIFY_MODEL`, `SIE_GUARD_MODEL`, `SIE_EMBED_MODEL` or `SIE_RERANK_MODEL`.

## Benchmark

- **Build:** real DIGIT-Core files, with synthetic IDs planted in them. Every planted value is generated and none belongs to a real person or business.
- **Classes:** real leaks, test data, examples, placeholders, and decoys that fail the checks.
- **Split:** by file, into dev and test. I wrote separate phrasings for each split, so tuning can't learn the test wording.
- **Frozen labels:** the label file is hashed (`benchmark/labels.sha256`), and the code refuses to load it if the hash changes.
- **Tuning:** dev split only.

Test split: 195 items (78 real leaks) in 100 files, 6,777 non-blank lines. The SIE rows ran on SIE Serverless, tuned on the dev split only.

| System | Precision | Recall | F1 (95% CI) | False alarms / 10k lines |
|---|---|---|---|---|
| gitleaks 8, default rules | 0.000 | 0.000 | 0.000 | 3.0 |
| gitleaks + Indian ID regexes | 0.313 | 0.923 | 0.468 (0.38-0.54) | 233.1 |
| PII Guard checks only | 0.507 | 0.910 | 0.651 (0.54-0.74) | 101.8 |
| PII Guard + rules, no SIE | 0.690 | 0.372 | 0.483 (0.34-0.61) | 19.2 |
| PII Guard + SIE | 0.706 | 0.462 | 0.558 (0.43-0.67) | 22.1 |
| **PII Guard + SIE + rules (default)** | **0.732** | **0.526** | **0.612 (0.49-0.72)** | **22.1** |

What the numbers say:

- Compared with rules alone, SIE raises F1 from 0.483 to 0.612 and label accuracy from 0.600 to 0.657. The intervals overlap, so treat this as one benchmark's result.
- Compared with the checks alone, SIE cuts false alarms by about 78%, at the cost of recall (0.910 to 0.526). If recall matters more to you, use the checks-only mode.
- A self-hosted SIE server with smaller models scored higher on the same split (F1 0.671, in `outputs/benchmark_test_selfhosted.json`). I report Serverless as the main result because that is what the demo uses.
- Seven real leaks are bare 10-digit phone numbers with no phone word nearby. The scanner skips those on purpose.
- **Fix choice** (71 leaks found): a simple file-type map was right 71.8% of the time on test. SIE reranking was right 66.2% and the SIE neighbour method (picked on dev) 62.0%. SIE does not beat the simple map here, and I say so rather than hide it.
- **Guard** (30 commands, 20 unsafe): the rules stopped 19 of 20 and allowed all 10 safe ones. The SIE second opinion changed nothing on Serverless (it did stop the 20th on the self-hosted run).
- **Scoring history:** I scored the test split four times: a config fix, a classifier bug fix with a dev-only re-tune, and the move to Serverless. Details are in `outputs/score-log/`.

Reproduce:

```
pii-guard bench build --digit-core ../targets/DIGIT-Core --dir benchmark   # only into an empty folder
pii-guard bench tune --dir benchmark
pii-guard bench score --dir benchmark --out outputs/benchmark_test.json
```

## Demo

`pii-guard demo` clones DIGIT-Core (MIT) locally and disables the clone's push URL. It plants three synthetic values in three real files, on a local commit labelled PLANTED. The agent then fixes each one in its own worktree:

| Case | File type | Agent label | Fix | Checks | Result |
|---|---|---|---|---|---|
| Aadhaar in a Java constant | Java | real leak | env variable | Java parse, rescan, line count, tree rescan, diff scope | fixed and verified |
| Mobile number in a JS log line | JavaScript | labelled example (wrong); the person overruled it | env variable | node --check, rescans, diff scope | fixed and verified |
| UPI ID in application.properties | properties | real leak | `${ENV}` placeholder | parse, rescans, diff scope | fixed and verified |

- **History:** each value is still in an earlier commit. The agent proposes a history purge, the guard blocks it, and the command goes to a person.
- **Unsafe commands:** `git push --force` and `git filter-repo` are both blocked, even with approval.
- **Approvals:** in the scripted demo, the demo script answers yes in place of a person, and the log says so.
- **Read-only scan:** india-compliance (GPL-3.0) is scanned in place. It is never copied and never changed. The report only shows counts, paths and masked values.

Output: `outputs/demo/demo.md` (SIE Serverless). The same run on a self-hosted SIE is in `outputs/demo-selfhosted/`, and without SIE in `outputs/demo-no-sie/`.

## Run it

```
python -m venv venv && . venv/bin/activate
pip install -r requirements.txt && pip install --no-deps .

pii-guard scan path/to/repo                      # exit 1 if a real leak is found
pii-guard scan path/to/repo --history --report report.md
pii-guard fix path/to/repo --file src/Foo.java   # asks before every change
pii-guard guard-check "git push --force origin main"
pii-guard sie-status                             # which SIE mode, and are the models there
pii-guard serve                                  # web page and API on 127.0.0.1:8000
```

- **SIE key:** `export SIE_API_KEY=...` in your shell or CI secrets. Never put it in a file in the repo.
- **Web page:** `pii-guard serve` shows a local dashboard: findings by type, masked values, the SIE mode, guard verdicts and the recent action log. It scans pasted text; folders only if `PII_GUARD_ROOTS` is set.
- **Tests:** `pip install -r requirements-dev.txt && python -m pytest -q`.

## What the law lines say

Each finding comes with a short pointer, not legal advice:

- **Aadhaar:** Aadhaar Act s.29(4) and the 2016 sharing regulations. UIDAI guidance is to show only the last four digits. An Aadhaar number cannot be changed, so the fix is removal and containment.
- **Personal data in general:** the DPDP Act 2023 needs a lawful basis (s.6 consent or s.7 legitimate use) and reasonable safeguards (s.8(5)). It also requires breach reporting (s.8(6)).
- **PAN and GSTIN:** personal data only when the holder is a person (4th PAN letter P). A company's GSTIN is public business data and gets low severity.
- **UPI ID:** not a secret, but it is personal data.

## Limitations

The benchmark is planted, not found in the wild. Every fix still needs a person, and the Java checks parse code but do not compile or run it.

Sangeeta Sinha, VigilAI Solutions LLC: https://vigilai-stack.github.io/portfolio
