# ENV fix for a leaked aadhaar

File: `core-services/egov-user/src/main/java/org/egov/user/EgovUserApplication.java` (value shown masked: XXXX-XXXX-9080)

```diff
--- a/core-services/egov-user/src/main/java/org/egov/user/EgovUserApplication.java
+++ b/core-services/egov-user/src/main/java/org/egov/user/EgovUserApplication.java
@@ -43,3 +43,3 @@
 
-    private static final String SUPPORT_ESCALATION_AADHAAR = "<AADHAAR>";
+    private static final String SUPPORT_ESCALATION_AADHAAR = System.getenv("PII_AADHAAR_A384C0");
     private static final String DATE_FORMAT = "dd-MM-yyyy HH:mm:ss";
```

Checks:
- syntax: pass (Java parse ok)
- rescan_file: pass (value gone from core-services/egov-user/src/main/java/org/egov/user/EgovUserApplication.java)
- structure: pass (line count unchanged)
- rescan_tree: pass (no new findings)
- diff_scope: pass (changed: core-services/egov-user/src/main/java/org/egov/user/EgovUserApplication.java)

Branch: pii-guard/case1-java-aadhaar-constant (local only; the agent does not push).
