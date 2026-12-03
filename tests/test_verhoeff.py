# Sangeeta Sinha | VigilAI Solutions LLC
from pii_guard import verhoeff


def test_known_vector():
    # Standard Verhoeff example: 236 -> check digit 3.
    assert verhoeff.is_valid("2363")
    assert not verhoeff.is_valid("2364")


def test_generate_round_trip():
    for prefix in ("23456789012", "98765432109", "55555555555", "70000000001"):
        assert verhoeff.is_valid(verhoeff.make_valid(prefix))


def test_single_digit_error_caught():
    good = verhoeff.make_valid("23456789012")
    for i in range(len(good)):
        d = str((int(good[i]) + 1) % 10)
        assert not verhoeff.is_valid(good[:i] + d + good[i + 1:])


def test_transposition_caught():
    good = verhoeff.make_valid("23456789012")
    swapped = good[1] + good[0] + good[2:]
    assert swapped == good or not verhoeff.is_valid(swapped)


def test_rejects_non_digits():
    assert not verhoeff.is_valid("12a4")
    assert not verhoeff.is_valid("")
