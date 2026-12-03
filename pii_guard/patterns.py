# Sangeeta Sinha | VigilAI Solutions LLC
"""The five Indian identity patterns, plus masking and hashing.

Aadhaar: 12 digits, first digit 2 to 9, last digit must pass the
Verhoeff check. PAN: five letters, four digits, one letter, and the
fourth letter names the holder type. GSTIN: two digit state code,
then a PAN, then an entity character, the letter Z, and a check
character computed with the base-36 mod-36 method. UPI ID: a name
at a bank handle. Phone: an Indian mobile number, 10 digits
starting 6 to 9, with or without a +91, 91 or 0 prefix. A bare
10 digit number only counts when a phone word sits near it, so
an order number or a year is not flagged as a phone number.

Only the masked form and a hash ever leave this module for reports
or logs. The full value stays in memory during a run so the same
value can be matched across files, and is never written out.
"""

import hashlib
import re

from . import verhoeff

# Fourth letter of a PAN names the holder type.
HOLDER_TYPES = {
    "P": "individual",
    "C": "company",
    "H": "Hindu undivided family",
    "F": "firm",
    "A": "association of persons",
    "T": "trust",
    "B": "body of individuals",
    "L": "local authority",
    "J": "artificial juridical person",
    "G": "government",
}

# GST state and union territory codes, 01 to 38, plus 97 and 99
# for special jurisdictions.
STATE_CODES = {f"{n:02d}" for n in range(1, 39)} | {"97", "99"}

# Bank handles seen on UPI IDs. A handle outside this list is still
# a candidate, but it is marked unknown and scores lower.
UPI_HANDLES = {
    "okaxis", "okhdfcbank", "okicici", "oksbi", "okbizaxis", "okbob",
    "okciti", "okyes", "okunion", "paytm", "ybl", "upi", "axl", "ibl",
    "sbi", "barodampay", "mahb", "kotak", "hdfcbank", "icici",
    "federal", "idfcfirst", "rbl", "jio", "apl", "aubank", "bandhan",
    "cbin", "boi", "cnrb", "dbs", "freecharge", "ubi", "punjab",
    "centralbank", "indianbank", "kvb", "tmb", "cityunion", "equitas",
    "jkb", "hdfc", "axis", "canara", "pnb", "yesbank", "indusind",
    "hsbc", "sc", "citi", "standardchartered", "deutsche", "karur",
    "tamilnad", "saraswat", "apgb", "utbi", "idbi", "jana", "csb",
    "dena", "vijaya", "corporation", "allahabad", "andhra",
    "syndicate", "obc", "uco", "psb", "icici", "idbi", "bandhan",
}

_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"

AADHAAR_RE = re.compile(r"(?<![0-9])(\d{4}[\s\-]?\d{4}[\s\-]?\d{4})(?![0-9])")
PAN_RE = re.compile(r"\b([A-Z]{5}[0-9]{4}[A-Z])\b")
GSTIN_RE = re.compile(r"\b(\d{2}[A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z])\b")
UPI_RE = re.compile(r"\b([A-Za-z0-9][A-Za-z0-9._\-]{1,29}@[A-Za-z][A-Za-z0-9]{1,19})\b")
PHONE_PREFIXED_RE = re.compile(
    r"(?<![\d+])((?:\+91|91|0)[\s\-]?[6-9]\d{4}[\s\-]?\d{5})(?![\d@])")
PHONE_BARE_RE = re.compile(r"(?<![\d+])[6-9]\d{4}[\s\-]?\d{5}(?![\d@])")

# Words that mark a bare 10 digit number as a phone number. The
# check looks 80 characters either side of the match. The boundary
# is a non-letter, not a word boundary, because code joins words
# with underscores: mobile must match inside SUPPORT_MOBILE.
PHONE_WORDS = ("phone", "mobile", "contact", "call", "tel",
               "telephone", "whatsapp")
_PHONE_WORD_RE = re.compile(
    r"(?<![A-Za-z])(?:phone|mobile|contact|call|tel|telephone"
    r"|whatsapp)(?![A-Za-z])",
    re.IGNORECASE)

KIND_ORDER = ("aadhaar", "pan", "gstin", "upi", "phone")


def _gstin_check_char(first14):
    """The 15th GSTIN character, from the first 14. Factor 1 on odd
    positions, 2 on even positions, digit sums in base 36."""
    total = 0
    for i, ch in enumerate(first14):
        factor = 1 if i % 2 == 0 else 2
        product = _ALPHABET.index(ch) * factor
        total += product // 36 + product % 36
    return _ALPHABET[(36 - total % 36) % 36]


def validate_aadhaar(raw):
    """Return (ok, reason) for a raw 12 digit string, separators
    already stripped."""
    if len(raw) != 12 or not raw.isdigit():
        return False, "not 12 digits"
    if raw[0] in "01":
        return False, "Aadhaar never starts with 0 or 1"
    if not verhoeff.is_valid(raw):
        return False, "Verhoeff check digit fails"
    if len(set(raw)) <= 2:
        return False, "repeated digit pattern, not a real number"
    return True, "Verhoeff check digit passes"


def validate_pan(value):
    """Return (ok, reason) for a PAN shaped string."""
    if not re.fullmatch(r"[A-Z]{5}[0-9]{4}[A-Z]", value or ""):
        return False, "does not match PAN shape"
    holder = HOLDER_TYPES.get(value[3])
    if holder is None:
        return False, "fourth letter is not a holder type"
    return True, "holder type is " + holder


def validate_gstin(value):
    """Return (ok, reason) for a GSTIN shaped string."""
    if not re.fullmatch(r"\d{2}[A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z]",
                        value or ""):
        return False, "does not match GSTIN shape"
    if value[:2] not in STATE_CODES:
        return False, "state code is not a real code"
    pan_ok, pan_reason = validate_pan(value[2:12])
    if not pan_ok:
        return False, "embedded PAN is bad: " + pan_reason
    if _gstin_check_char(value[:14]) != value[14]:
        return False, "check character fails"
    return True, "check character passes"


def validate_upi(value, context=""):
    """Return (ok, reason) for a UPI ID shaped string.

    A known handle is enough on its own. An unknown handle needs
    UPI words nearby (upi, pay, gpay, phonepe, bhim, paytm); a bare
    name at an unknown word with no such words is almost always a
    fragment of an email address, not a UPI ID. With no context
    given, an unknown handle still counts as a candidate."""
    if "@" not in (value or ""):
        return False, "no bank handle"
    name, handle = value.rsplit("@", 1)
    if len(name) < 2 or len(handle) < 2:
        return False, "name or handle too short"
    if handle.lower() in UPI_HANDLES:
        return True, "known bank handle " + handle.lower()
    if context:
        words = ("upi", "pay", "gpay", "phonepe", "bhim", "paytm")
        if not any(w in context.lower() for w in words):
            return False, ("unknown bank handle and no UPI words "
                           "nearby; looks like an email fragment")
    return True, "unknown bank handle " + handle.lower()


def _normalise_phone(raw):
    """The 10 digits of a phone number, prefix stripped."""
    digits = re.sub(r"\D", "", raw or "")
    if len(digits) == 12 and digits.startswith("91"):
        digits = digits[2:]
    elif len(digits) == 11 and digits.startswith("0"):
        digits = digits[1:]
    return digits


def _is_sequential(digits):
    """True for strictly rising or falling digit runs, the shapes
    test data uses: 0123456789, 1234567890, 9876543210."""
    if len(digits) < 2:
        return False
    steps = [int(digits[i + 1]) - int(digits[i])
             for i in range(len(digits) - 1)]
    return all(s == 1 for s in steps) or all(s == -1 for s in steps)


def validate_phone(raw):
    """Return (ok, reason) for a phone shaped string."""
    digits = _normalise_phone(raw)
    if len(digits) != 10 or not digits.isdigit():
        return False, "not a 10 digit number after the prefix"
    if digits[0] not in "6789":
        return False, "Indian mobile numbers start with 6, 7, 8 or 9"
    if len(set(digits)) == 1:
        return False, "repeated digit pattern, not a real number"
    if _is_sequential(digits):
        return False, "sequential digits, a test shape"
    return True, "10 digits starting 6 to 9"


def _phone_context_ok(text, start, end):
    """True when a phone word sits within 80 characters of a bare
    10 digit match. A prefixed match never needs this check."""
    window = text[max(0, start - 80):end + 80]
    return bool(_PHONE_WORD_RE.search(window))


def mask(value, kind, prefixed=False):
    """Masked form for reports and logs. Never the full value."""
    if kind == "aadhaar":
        digits = re.sub(r"\D", "", value)
        return "XXXX-XXXX-" + digits[-4:]
    if kind == "pan":
        return value[:5] + "****" + value[-1:]
    if kind == "gstin":
        return value[:2] + "***********" + value[-1:]
    if kind == "upi":
        name, handle = value.rsplit("@", 1)
        return name[0] + "***@" + handle
    if kind == "phone":
        digits = _normalise_phone(value)
        if prefixed:
            return "+91-XXXXX-" + digits[-4:]
        return "XXXXXX" + digits[-4:]
    return "***"


def value_hash(value):
    """SHA-256 of the normalised value, for matching the same value
    across files without storing the value itself."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


def _normalise_aadhaar(raw):
    return re.sub(r"\D", "", raw)


def find_candidates(text, source):
    """All candidates in one text. Each candidate is a dict with
    kind, value, masked, hash, span, valid and reason. Overlapping
    matches are dropped in favour of the longer one, so the PAN
    inside a GSTIN is not reported twice."""
    found = []

    def add(kind, value, start, end, prefixed=False):
        if kind == "aadhaar":
            ok, reason = validate_aadhaar(value)
        elif kind == "pan":
            ok, reason = validate_pan(value)
        elif kind == "gstin":
            ok, reason = validate_gstin(value)
        elif kind == "phone":
            ok, reason = validate_phone(value)
        else:
            ok, reason = validate_upi(value)
        found.append({
            "kind": kind,
            "value": value,
            "masked": mask(value, kind, prefixed=prefixed),
            "hash": value_hash(kind + ":" + value),
            "span": (start, end),
            "valid": ok,
            "reason": reason,
            "source": source,
        })

    for match in GSTIN_RE.finditer(text):
        add("gstin", match.group(1), match.start(1), match.end(1))
    for match in AADHAAR_RE.finditer(text):
        raw = _normalise_aadhaar(match.group(1))
        add("aadhaar", raw, match.start(1), match.end(1))
    for match in PAN_RE.finditer(text):
        add("pan", match.group(1), match.start(1), match.end(1))
    for match in UPI_RE.finditer(text):
        value = match.group(1)
        # Skip email addresses: a dot right after the handle means
        # this is a domain, not a UPI handle.
        after = text[match.end(1):match.end(1) + 1]
        if after == ".":
            continue
        line_start = text.rfind("\n", 0, match.start(1)) + 1
        line_end = text.find("\n", match.end(1))
        if line_end == -1:
            line_end = len(text)
        line = text[line_start:line_end]
        ok, reason = validate_upi(value, line)
        found.append({
            "kind": "upi",
            "value": value,
            "masked": mask(value, "upi"),
            "hash": value_hash("upi:" + value),
            "span": (match.start(1), match.end(1)),
            "valid": ok,
            "reason": reason,
            "source": source,
        })

    upi_spans = [c["span"] for c in found if c["kind"] == "upi"]

    def _inside_upi(start, end):
        return any(s <= start and end <= e for s, e in upi_spans)

    for match in PHONE_PREFIXED_RE.finditer(text):
        # A phone number inside a UPI ID is one UPI finding, not
        # a UPI plus a phone.
        if _inside_upi(match.start(1), match.end(1)):
            continue
        raw = match.group(1)
        add("phone", _normalise_phone(raw),
            match.start(1), match.end(1), prefixed=True)
    for match in PHONE_BARE_RE.finditer(text):
        if _inside_upi(match.start(), match.end()):
            continue
        # A bare 10 digit number only counts with a phone word
        # nearby, so an order number or a year is not flagged.
        if not _phone_context_ok(text, match.start(), match.end()):
            continue
        add("phone", _normalise_phone(match.group(0)),
            match.start(), match.end())

    found.sort(key=lambda c: (c["span"][0], -(c["span"][1] - c["span"][0])))
    kept = []
    for cand in found:
        start, end = cand["span"]
        if any(start < k["span"][1] and end > k["span"][0] for k in kept):
            continue
        kept.append(cand)
    kept.sort(key=lambda c: c["span"][0])
    return kept
