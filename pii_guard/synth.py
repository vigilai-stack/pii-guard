# Sangeeta Sinha | VigilAI Solutions LLC
"""Synthetic identity numbers for tests and the benchmark.

Every value here is generated from a seeded random source with the
correct (or deliberately wrong) check characters. None is looked up
or taken from any record. A random valid-looking number can by chance
equal a real one, but it is never paired with a real name.
"""

import random

from . import patterns, verhoeff

_AZ = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
_HANDLES = ["okhdfcbank", "okaxis", "ybl", "okicici", "paytm", "oksbi", "ibl", "axl"]
_NAMES = ["ravi", "anita", "farhan", "lakshmi", "gurpreet", "meenal", "joseph",
          "sunita", "irfan", "deepa", "harish", "kiran", "nandini", "suresh"]


def aadhaar(rng):
    while True:
        v = verhoeff.make_valid(str(rng.randint(2, 9)) + "".join(rng.choice("0123456789") for _ in range(10)))
        if patterns.validate_aadhaar(v)[0]:
            return v


def pan(rng, holder=None):
    holder = holder or rng.choice("PPPPCCFHT")
    return ("".join(rng.choice(_AZ) for _ in range(3)) + holder + rng.choice(_AZ)
            + "".join(rng.choice("0123456789") for _ in range(4)) + rng.choice(_AZ))


def gstin(rng, holder=None):
    first14 = (rng.choice(sorted(patterns.STATE_CODES - {"97", "99"})) + pan(rng, holder)
               + rng.choice("123456789") + "Z")
    return first14 + patterns._gstin_check_char(first14)


def upi(rng):
    return "%s.%s%d@%s" % (rng.choice(_NAMES), rng.choice(_NAMES), rng.randint(1, 99),
                           rng.choice(_HANDLES))


def phone(rng, style=None):
    while True:
        d = rng.choice("6789") + "".join(rng.choice("0123456789") for _ in range(9))
        if patterns.validate_phone(d)[0]:
            break
    style = style or rng.choice(["plus", "plus_space", "bare"])
    if style == "plus":
        return "+91" + d
    if style == "plus_space":
        return "+91 " + d[:5] + " " + d[5:]
    return d


def make(kind, rng):
    return {"aadhaar": aadhaar, "pan": pan, "gstin": gstin, "upi": upi, "phone": phone}[kind](rng)


# Values that look right but fail the deterministic checks.
def bad_aadhaar(rng):
    while True:
        v = str(rng.randint(2, 9)) + "".join(rng.choice("0123456789") for _ in range(11))
        if not verhoeff.is_valid(v):
            return v


def bad_pan(rng):
    holder = rng.choice([c for c in _AZ if c not in patterns.HOLDER_TYPES])
    return pan(rng, holder)


def bad_gstin(rng):
    good = gstin(rng)
    return good[:-1] + rng.choice([c for c in "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ" if c != good[-1]])


def bad_phone(rng):
    return rng.choice(["9876543210", "9999999999", "8888888888", "7777777777", "6789012345"])


def bad_upi(rng):
    return "%s@%s" % (rng.choice(_NAMES), rng.choice(["corpmail", "intranet", "build", "jenkins"]))


def make_bad(kind, rng):
    return {"aadhaar": bad_aadhaar, "pan": bad_pan, "gstin": bad_gstin, "phone": bad_phone,
            "upi": bad_upi}[kind](rng)


def rng(seed):
    return random.Random(seed)
