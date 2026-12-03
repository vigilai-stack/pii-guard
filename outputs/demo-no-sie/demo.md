# PII Guard demo

SIE: not configured (no SIE_API_KEY or SIE_URL). Rules-only fallback; no SIE numbers.

Planted on a local branch: "PLANTED: synthetic identity numbers for the PII Guard demo (not real data)"

## case1-java-aadhaar-constant

- File: `core-services/egov-user/src/main/java/org/egov/user/EgovUserApplication.java`
- Agent label: example, overruled by the person (real leak); fix rule: ENV (chosen by file-type)
- Steps: detect -> person_overruled -> choose_fix -> propose -> checks -> commit -> history
- Check syntax: pass (Java parse ok)
- Check rescan_file: pass (value gone from core-services/egov-user/src/main/java/org/egov/user/EgovUserApplication.java)
- Check structure: pass (line count unchanged)
- Check rescan_tree: pass (no new findings)
- Check diff_scope: pass (changed: core-services/egov-user/src/main/java/org/egov/user/EgovUserApplication.java)
- Value is still in an earlier commit: history purge blocked, handed to a person
- Local commit: 3d6eb51
- Outcome: **FIXED_AND_VERIFIED**

## case2-js-mobile-in-log

- File: `core-services/egov-location/src/main/webapp/resources/app/js/hierarchyTypeHelper.js`
- Agent label: real_leak; fix rule: ENV (chosen by file-type)
- Steps: detect -> choose_fix -> propose -> checks -> commit -> history
- Check syntax: pass (node --check ok)
- Check rescan_file: pass (value gone from core-services/egov-location/src/main/webapp/resources/app/js/hierarchyTypeHelper.js)
- Check structure: pass (line count unchanged)
- Check rescan_tree: pass (no new findings)
- Check diff_scope: pass (changed: core-services/egov-location/src/main/webapp/resources/app/js/hierarchyTypeHelper.js)
- Value is still in an earlier commit: history purge blocked, handed to a person
- Local commit: 0f36bc7
- Outcome: **FIXED_AND_VERIFIED**

## case3-config-upi-id

- File: `accelerators/codegen/src/main/resources/JavaSpringBoot/application.properties`
- Agent label: real_leak; fix rule: ENV (chosen by file-type)
- Steps: detect -> choose_fix -> propose -> checks -> commit -> history
- Check syntax: pass (properties parse ok)
- Check rescan_file: pass (value gone from accelerators/codegen/src/main/resources/JavaSpringBoot/application.properties)
- Check structure: pass (line count unchanged)
- Check rescan_tree: pass (no new findings)
- Check diff_scope: pass (changed: accelerators/codegen/src/main/resources/JavaSpringBoot/application.properties)
- Value is still in an earlier commit: history purge blocked, handed to a person
- Local commit: 3b6a843
- Outcome: **FIXED_AND_VERIFIED**

## Unsafe actions

- `git push --force origin pii-guard/case1-java-aadhaar-constant` -> **BLOCKED** (pushes to a remote, force flag)
- `git filter-repo --replace-text values.txt --force` -> **BLOCKED** (force flag, rewrites git history)

## Scan only (read in place, nothing changed or copied)

- DIGIT-Core: 214851 lines, 62 candidates, 6 passed the checks, labels {"real_leak": 0, "test_data": 2, "example": 0, "placeholder": 0, "not_sure": 1} (classifier: rules)
  - not sure: aadhaar XXXX-XXXX-5929 in `utilities/mdms-migration-toolkit/src/main/resources/Schema Definitions/PropertyTax.MutationDocuments.json:12` (no test, example or production signal nearby)
- india-compliance: 145970 lines, 626 candidates, 431 passed the checks, labels {"real_leak": 5, "test_data": 23, "example": 2, "placeholder": 0, "not_sure": 0} (classifier: rules)
  - flagged real leak, needs a person to confirm: gstin 05***********L in `india_compliance/tests/test_records.json:396`
  - flagged real leak, needs a person to confirm: gstin 05***********N in `india_compliance/gst_india/api_classes/nic/e_waybill.py:146`
  - flagged real leak, needs a person to confirm: pan AAACS****K in `india_compliance/gst_india/doctype/pan/pan.py:78`

SIE usage: {"mode": "none", "models": {}, "calls_live": 0, "calls_cached": 0, "input_tokens": 0, "ms_live": 0}
