# Sangeeta Sinha | VigilAI Solutions LLC
"""What each kind of finding means under Indian law, and what to do.

These lines are pointers for the engineer, not legal advice. They are
kept short and conservative on purpose:

* Aadhaar: the Aadhaar Act 2016, s.29(4), bars publishing, displaying
  or posting an Aadhaar number publicly except as regulations allow.
  The Aadhaar (Sharing of Information) Regulations 2016, reg. 6, require
  Aadhaar numbers to be kept confidential and redacted or blacked out
  in any record that is made public. UIDAI guidance is to mask any
  display to the last four digits. An Aadhaar number cannot be changed,
  so the fix is removal and containment.
* PAN, UPI ID, phone number of an individual: personal data under the
  Digital Personal Data Protection Act 2023. Keeping it in code, config
  or logs needs a lawful basis (consent, s.6, or a legitimate use, s.7)
  and reasonable security safeguards (s.8(5)). A personal data breach
  has to be reported to the Data Protection Board and to the people
  affected (s.8(6)).
* GSTIN: public business registration data. It is personal data only
  when the holder is an individual (a sole proprietor), because the
  PAN inside it is then that person's own PAN (fourth letter P).
"""

_AADHAAR_LAW = (
    "Aadhaar Act 2016 s.29(4): an Aadhaar number must not be published, "
    "displayed or posted publicly except as regulations allow. Aadhaar "
    "(Sharing of Information) Regulations 2016 reg. 6: keep Aadhaar "
    "numbers confidential and redact them in any record made public; "
    "UIDAI guidance is to show at most the last 4 digits.")
_DPDP = (
    "DPDP Act 2023: personal data of an individual. Storing it in code, "
    "config or logs needs a lawful basis (s.6 consent or s.7 legitimate "
    "use) and reasonable security safeguards (s.8(5)); a breach must be "
    "reported to the Data Protection Board and the people affected "
    "(s.8(6)).")


def pan_holder_is_individual(pan):
    return len(pan) == 10 and pan[3] == "P"


def law_line(kind, value=""):
    """One law line for a finding. value is only read in memory to
    tell a personal PAN/GSTIN from a business one; it is never
    returned."""
    if kind == "aadhaar":
        return _AADHAAR_LAW
    if kind == "pan":
        if value and not pan_holder_is_individual(value):
            return ("PAN of a company, firm, trust or other entity: a "
                    "business identifier, not personal data under the "
                    "DPDP Act 2023. Keep it out of logs as good hygiene.")
        return "PAN of an individual. " + _DPDP
    if kind == "gstin":
        if value and pan_holder_is_individual(value[2:12]):
            return ("GSTIN of a sole proprietor: the embedded PAN is the "
                    "person's own, so treat it as personal data. " + _DPDP)
        return ("GSTIN of a business: public registration data, not "
                "personal data. Usually no legal duty; keep config clean.")
    if kind == "upi":
        return ("UPI ID of a person. " + _DPDP + " A UPI ID is not a "
                "secret, so the risk is linking it with other data in "
                "logs and dumps.")
    if kind == "phone":
        return "Mobile number of a person. " + _DPDP
    return ""


SEVERITY = {"aadhaar": "high", "pan": "high", "gstin": "medium",
            "upi": "medium", "phone": "high"}


def severity(kind, value=""):
    if kind == "gstin" and value and not pan_holder_is_individual(value[2:12]):
        return "low"
    if kind == "pan" and value and not pan_holder_is_individual(value):
        return "low"
    return SEVERITY.get(kind, "medium")


ACTION = {
    "aadhaar": ("Remove the number from the code, config or log. Keep only "
                "a masked form (last 4 digits) or a vault reference key. An "
                "Aadhaar number cannot be changed, so if it was ever pushed, "
                "a person purges it from history and informs the data owner."),
    "pan": ("Remove the PAN from the file and read it from a secret store "
            "or the database at run time; mask it in logs (first 5 and last "
            "character hidden). If it was pushed, a person purges history."),
    "gstin": ("For a sole proprietor, handle it like a PAN. For a business "
              "GSTIN, move it to configuration if it should not be in code."),
    "upi": ("Remove the UPI ID from code and logs, or mask it (first letter "
            "and handle only). Use a synthetic ID in tests."),
    "phone": ("Remove the number from the code or log, or mask it to the last "
              "4 digits. Use a synthetic number in tests. If it was pushed, a "
              "person purges history."),
}
