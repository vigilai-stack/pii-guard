# ENV fix for a leaked phone

File: `core-services/egov-location/src/main/webapp/resources/app/js/hierarchyTypeHelper.js` (value shown masked: +91-XXXXX-3186)

```diff
--- a/core-services/egov-location/src/main/webapp/resources/app/js/hierarchyTypeHelper.js
+++ b/core-services/egov-location/src/main/webapp/resources/app/js/hierarchyTypeHelper.js
@@ -44,2 +44,2 @@
 			}
-console.log("sms fallback sent to mobile", "<PHONE>");
+console.log("sms fallback sent to mobile", process.env.PII_PHONE_F2A59F);
```

Checks:
- syntax: pass (node --check ok)
- rescan_file: pass (value gone from core-services/egov-location/src/main/webapp/resources/app/js/hierarchyTypeHelper.js)
- structure: pass (line count unchanged)
- rescan_tree: pass (no new findings)
- diff_scope: pass (changed: core-services/egov-location/src/main/webapp/resources/app/js/hierarchyTypeHelper.js)

Branch: pii-guard/case2-js-mobile-in-log (local only; the agent does not push).
