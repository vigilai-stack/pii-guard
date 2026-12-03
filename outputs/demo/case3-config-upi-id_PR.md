# ENV fix for a leaked upi

File: `accelerators/codegen/src/main/resources/JavaSpringBoot/application.properties` (value shown masked: r***@okaxis)

```diff
--- a/accelerators/codegen/src/main/resources/JavaSpringBoot/application.properties
+++ b/accelerators/codegen/src/main/resources/JavaSpringBoot/application.properties
@@ -3,2 +3,2 @@
 
-egov.payment.refund.default.payee.vpa=<UPI>
+egov.payment.refund.default.payee.vpa=${PII_UPI_962371}
```

Checks:
- syntax: pass (properties parse ok)
- rescan_file: pass (value gone from accelerators/codegen/src/main/resources/JavaSpringBoot/application.properties)
- structure: pass (line count unchanged)
- rescan_tree: pass (no new findings)
- diff_scope: pass (changed: accelerators/codegen/src/main/resources/JavaSpringBoot/application.properties)

Branch: pii-guard/case3-config-upi-id (local only; the agent does not push).
