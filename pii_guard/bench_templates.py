# Sangeeta Sinha | VigilAI Solutions LLC
"""Planting templates for the benchmark, in two separate pools.

Pool A is used only for the development split (tuning). Pool B is
used only for the held-out test split. The two pools were written
separately, with different wording, field names and code shapes, so a
classifier tuned on A cannot pass B by memorising phrases.

Placeholders: {v} value, {f} field name, {k} config key, {K} kind name.
Each template carries the label (class) and the fix rule a careful
engineer would pick (ENV, MASK, or IGNORE for non-leaks).
"""

FIELDS = {
    "A": {"aadhaar": ["aadhaarNumber", "uidNo"], "pan": ["panNumber", "panCard"],
          "gstin": ["gstin", "gstNumber"], "upi": ["upiId", "vpa"],
          "phone": ["mobileNumber", "contactNo"]},
    "B": {"aadhaar": ["citizenUid", "aadhaarRef"], "pan": ["ownerPan", "taxPan"],
          "gstin": ["supplierGstin", "gstReg"], "upi": ["payeeVpa", "collectUpi"],
          "phone": ["altMobile", "smsTarget"]},
}

KIND_NAME = {"aadhaar": "Aadhaar", "pan": "PAN", "gstin": "GSTIN", "upi": "UPI ID",
             "phone": "mobile number"}

T = []


def t(pool, cls, host, text, rule, hard=False, kinds=None):
    T.append({"pool": pool, "cls": cls, "host": host, "text": text, "rule": rule,
              "hard": hard, "kinds": kinds})


# ------------------------------------------------------------ pool A (dev)
t("A", "real_leak", "java_main", '    private static final String DEFAULT_{F} = "{v}";', "ENV")
t("A", "real_leak", "java_main", '        user.set{Fc}("{v}");', "ENV")
t("A", "real_leak", "java_main", '        log.info("Fetched record for {f}={v} status=VERIFIED");', "MASK")
t("A", "real_leak", "js", 'const {f} = "{v}";', "ENV")
t("A", "real_leak", "js", 'console.log("otp sent for", "{v}");', "MASK")
t("A", "real_leak", "properties", "egov.{k}={v}", "ENV")
t("A", "real_leak", "yaml", '{k}: "{v}"', "ENV")
t("A", "real_leak", "sql", "INSERT INTO eg_user (id, name, {f}) VALUES (9001, 'Ravi Kulkarni', '{v}');", "MASK")
t("A", "real_leak", "log", "2026-11-03 11:02:44.118  INFO 1 --- [nio-8080-exec-3] o.e.u.s.UserService : created user {f}={v}", "MASK")
t("A", "real_leak", "md", "Escalation from the helpdesk: caller gave {K} {v}, call back before Friday.", "MASK", hard=True)
t("A", "real_leak", "java_test", '        // copied from prod export for bug 812\n        String {f} = "{v}";', "MASK", hard=True)

t("A", "test_data", "java_test", '        String {f} = "{v}";\n        assertTrue(validator.isValid({f}));', "IGNORE")
t("A", "test_data", "java_test", '        request.set{Fc}("{v}");', "IGNORE")
t("A", "test_data", "test_json", '"{f}": "{v}",', "IGNORE")

t("A", "example", "java_main", "     * @param {f} the {K}, for example {v}", "IGNORE")
t("A", "example", "md", "The `{f}` field takes a value such as {v}.", "IGNORE")
t("A", "example", "js", "// expected shape: {v}", "IGNORE")

t("A", "placeholder", "properties", "egov.{k}={v}  # replace before go-live", "IGNORE")
t("A", "placeholder", "java_main", '    private String {f} = "{v}"; // default until config is loaded', "IGNORE")
t("A", "placeholder", "yaml", '{k}: "{v}"  # changeme', "IGNORE")

t("A", "decoy", "java_main", '        String orderRef = "{v}";', "NONE")
t("A", "decoy", "properties", "egov.batch.id={v}", "NONE")
t("A", "decoy", "sql", "UPDATE eg_txn SET ref = '{v}' WHERE id = 4;", "NONE")
t("A", "decoy", "log", "2026-11-03 11:05:10.002 DEBUG 1 --- [scheduling-1] o.e.j.Job : batch {v} done", "NONE")

# ------------------------------------------------------- pool B (held out)
t("B", "real_leak", "java_main", '    static final String OPS_ESCALATION_{F} = "{v}";', "ENV")
t("B", "real_leak", "java_main", '        payload.put("{f}", "{v}"); // hotfix for ticket 4417', "ENV")
t("B", "real_leak", "java_main", '        logger.debug("payout beneficiary {v} queued for tenant pb.amritsar");', "MASK")
t("B", "real_leak", "java_main", '            throw new CustomException("INVALID_OWNER", "Owner {v} not found in registry");', "MASK")
t("B", "real_leak", "js", "  {f}: '{v}',", "ENV")
t("B", "real_leak", "js", "    console.info(`retrying sms for {v}`);", "MASK")
t("B", "real_leak", "properties", "notification.sms.fallback.{k} = {v}", "ENV")
t("B", "real_leak", "yaml", "{k}: {v}", "ENV")
t("B", "real_leak", "sql", "UPDATE eg_citizen SET {f} = '{v}' WHERE id = 7712;", "MASK")
t("B", "real_leak", "log", "[2026-11-21T09:14:07Z] WARN  PaymentWorker - collect failed for {v}, retry 2", "MASK")
t("B", "real_leak", "log", "2026-11-22 18:40:51,903 ERROR [egov-pt] PropertyService - duplicate owner record {f}={v}", "MASK")
t("B", "real_leak", "md", "Incident 233 notes: affected account {v} (taken from the support call).", "MASK", hard=True)
t("B", "real_leak", "java_test", '        // repro data from customer ticket 5531\n        input.setValue("{v}");', "MASK", hard=True)

t("B", "test_data", "java_test", '        when(repo.findBy{Fc}("{v}")).thenReturn(Optional.of(stubUser));', "IGNORE")
t("B", "test_data", "java_test", '        assertEquals("{v}", response.get{Fc}());', "IGNORE")
t("B", "test_data", "test_json", '"{f}" : "{v}"', "IGNORE")

t("B", "example", "java_main", "    // format: {v} (digits and letters only, no spaces)", "IGNORE")
t("B", "example", "md", "| {f} | string | {K}, e.g. `{v}` |", "IGNORE")
t("B", "example", "js", "/* sample input -> {v} */", "IGNORE")

t("B", "placeholder", "java_main", '    @Value("${{app.{k}:{v}}}")', "IGNORE", hard=True)
t("B", "placeholder", "properties", "default.{k}: {v}  # set per environment", "IGNORE")
t("B", "placeholder", "yaml", "{k}: {v}  # TBD for each tenant", "IGNORE")

t("B", "decoy", "java_main", '        long correlationId = {v}L;', "NONE", kinds=["aadhaar", "phone"])
t("B", "decoy", "java_main", '        String receiptNo = "{v}";', "NONE")
t("B", "decoy", "yaml", "build.tag: {v}", "NONE")
t("B", "decoy", "log", "[2026-11-21T09:20:00Z] INFO  Scheduler - job {v} finished in 812 ms", "NONE")
