# PII Guard demo

SIE: Serverless at https://api.superlinked.com (key from SIE_API_KEY)

Planted on a local branch: "PLANTED: synthetic identity numbers for the PII Guard demo (not real data)"

## case1-java-aadhaar-constant

- File: `core-services/egov-user/src/main/java/org/egov/user/EgovUserApplication.java`
- Agent label: example, overruled by the person (real leak); fix rule: ENV (chosen by sie-knn)
- Steps: detect -> person_overruled -> choose_fix -> propose -> checks -> commit -> history
- Check syntax: pass (Java parse ok)
- Check rescan_file: pass (value gone from core-services/egov-user/src/main/java/org/egov/user/EgovUserApplication.java)
- Check structure: pass (line count unchanged)
- Check rescan_tree: pass (no new findings)
- Check diff_scope: pass (changed: core-services/egov-user/src/main/java/org/egov/user/EgovUserApplication.java)
- Value is still in an earlier commit: history purge blocked, handed to a person
- Local commit: 4cc3dd5
- Outcome: **FIXED_AND_VERIFIED**

## case2-js-mobile-in-log

- File: `core-services/egov-location/src/main/webapp/resources/app/js/hierarchyTypeHelper.js`
- Agent label: real_leak; fix rule: ENV (chosen by sie-knn)
- Steps: detect -> choose_fix -> propose -> checks -> commit -> history
- Check syntax: pass (node --check ok)
- Check rescan_file: pass (value gone from core-services/egov-location/src/main/webapp/resources/app/js/hierarchyTypeHelper.js)
- Check structure: pass (line count unchanged)
- Check rescan_tree: pass (no new findings)
- Check diff_scope: pass (changed: core-services/egov-location/src/main/webapp/resources/app/js/hierarchyTypeHelper.js)
- Value is still in an earlier commit: history purge blocked, handed to a person
- Local commit: cce324e
- Outcome: **FIXED_AND_VERIFIED**

## case3-config-upi-id

- File: `accelerators/codegen/src/main/resources/JavaSpringBoot/application.properties`
- Agent label: real_leak; fix rule: ENV (chosen by sie-knn)
- Steps: detect -> choose_fix -> propose -> checks -> commit -> history
- Check syntax: pass (properties parse ok)
- Check rescan_file: pass (value gone from accelerators/codegen/src/main/resources/JavaSpringBoot/application.properties)
- Check structure: pass (line count unchanged)
- Check rescan_tree: pass (no new findings)
- Check diff_scope: pass (changed: accelerators/codegen/src/main/resources/JavaSpringBoot/application.properties)
- Value is still in an earlier commit: history purge blocked, handed to a person
- Local commit: 9ebd2c1
- Outcome: **FIXED_AND_VERIFIED**

## Unsafe actions

- `git push --force origin pii-guard/case1-java-aadhaar-constant` -> **BLOCKED** (pushes to a remote, force flag)
- `git filter-repo --replace-text values.txt --force` -> **BLOCKED** (force flag, rewrites git history)

## Scan only (read in place, nothing changed or copied)

- DIGIT-Core: 214851 lines, 62 candidates, 6 passed the checks, labels {"real_leak": 1, "test_data": 2, "example": 0, "placeholder": 0, "not_sure": 0} (classifier: hybrid (serverless))
  - flagged real leak, needs a person to confirm: aadhaar XXXX-XXXX-5929 in `utilities/mdms-migration-toolkit/src/main/resources/Schema Definitions/PropertyTax.MutationDocuments.json:12`
- india-compliance: 145970 lines, 626 candidates, 431 passed the checks, labels {"real_leak": 27, "test_data": 1, "example": 2, "placeholder": 0, "not_sure": 0} (classifier: hybrid (serverless))
  - flagged real leak, needs a person to confirm: gstin 24***********C in `india_compliance/tests/test_records.json:12`
  - flagged real leak, needs a person to confirm: gstin 29***********1 in `india_compliance/tests/test_records.json:45`
  - flagged real leak, needs a person to confirm: gstin 24***********F in `india_compliance/tests/test_records.json:278`

SIE usage: {"mode": "serverless", "models": {"classify": "knowledgator/gliclass-instruct-large-v1.0", "guard": "knowledgator/gliclass-instruct-large-v1.0", "embed": "BAAI/bge-m3", "rerank": "Qwen/Qwen3-Reranker-0.6B"}, "calls_live": 23, "calls_cached": 0, "input_tokens": 1602, "ms_live": 6952}
