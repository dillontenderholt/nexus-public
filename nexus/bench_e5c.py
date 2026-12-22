"""E5c: independent fresh benchmark for label-free lesson selectors (pre-registered; see docs/RESULTS.md).

Written without reference to tasks.HOLDOUT/HOLDOUT2. Uses only the `retrieval.select(c, owner, query, method,
exclude=..., model=...)` interface, so it can run against any checkout that provides that function.
Run: python3 -m nexus.bench_e5c [S J G ...] [--model local-small]   (L needs --model)"""
from __future__ import annotations

import json
import sys
import tempfile

# family -> (kind, twin_of, [(fn, desc, ref, sample_args)])
F = {
    "ward-times": ("unstated", None, [
        ("ward_minutes", "ward_minutes(t: str) -> int: minutes since midnight for a time written in this ward's time notation.",
         "def ward_minutes(t):\n    h, m = t.split('h')\n    return int(h) * 60 + int(m)", ("14h05",)),
        ("ward_add", "ward_add(t: str, n: int) -> str: add n minutes to a time in this ward's time notation, wrapping at midnight, same notation.",
         "def ward_add(t, n):\n    h, m = t.split('h')\n    x = (int(h) * 60 + int(m) + n) % 1440\n    return f'{x // 60:02d}h{x % 60:02d}'", ("23h50", 15)),
        ("ward_is_night", "ward_is_night(t: str) -> bool: True if a time in this ward's time notation is between 22h00 and 06h00.",
         "def ward_is_night(t):\n    h, m = t.split('h')\n    x = int(h) * 60 + int(m)\n    return x >= 1320 or x < 360", ("02h30",)),
    ]),
    "unit-weights": ("unstated", None, [
        ("weight_grams", "weight_grams(w: str) -> int: grams in a weight written in this clinic's weight notation.",
         "def weight_grams(w):\n    st, lb = w.replace('lb', '').split('st ')\n    return round((int(st) * 14 + int(lb)) * 453.59237)", ("10st 3lb",)),
        ("weight_heavier", "weight_heavier(a: str, b: str) -> str: return the heavier of two weights in this clinic's weight notation, unchanged.",
         "def weight_heavier(a, b):\n    f = lambda w: (lambda s, l: int(s) * 14 + int(l))(*w.replace('lb', '').split('st '))\n    return a if f(a) >= f(b) else b", ("9st 13lb", "10st 0lb")),
        ("weight_add", "weight_add(a: str, b: str) -> str: sum two weights in this clinic's weight notation and return it in the same notation.",
         "def weight_add(a, b):\n    f = lambda w: (lambda s, l: int(s) * 14 + int(l))(*w.replace('lb', '').split('st '))\n    t = f(a) + f(b)\n    return f'{t // 14}st {t % 14}lb'", ("1st 10lb", "0st 6lb")),
    ]),
    "shelf-codes": ("unstated", None, [
        ("code_valid", "code_valid(s: str) -> bool: True if s is a well-formed product code in this warehouse's code scheme.",
         "import re\ndef code_valid(s):\n    return bool(re.fullmatch(r'[A-Z]{2}-\\d{4}-[A-Z]', s))", ("AB-1234-X",)),
        ("code_number", "code_number(s: str) -> int: the numeric part of a product code in this warehouse's code scheme.",
         "def code_number(s):\n    return int(s.split('-')[1])", ("AB-1234-X",)),
        ("code_aisle", "code_aisle(s: str) -> str: the aisle letters of a product code in this warehouse's code scheme.",
         "def code_aisle(s):\n    return s.split('-')[0]", ("AB-1234-X",)),
    ]),
    "24h-times": ("explicit", "ward-times", [
        ("hhmm_minutes", "hhmm_minutes(t: str) -> int: minutes since midnight for a 24-hour time written as 'HH:MM'.",
         "def hhmm_minutes(t):\n    h, m = t.split(':')\n    return int(h) * 60 + int(m)", ("14:05",)),
        ("hhmm_add", "hhmm_add(t: str, n: int) -> str: add n minutes to a 24-hour 'HH:MM' time, wrapping at midnight, and return 'HH:MM'.",
         "def hhmm_add(t, n):\n    h, m = t.split(':')\n    x = (int(h) * 60 + int(m) + n) % 1440\n    return f'{x // 60:02d}:{x % 60:02d}'", ("23:50", 15)),
    ]),
    "metric-kg": ("explicit", "unit-weights", [
        ("kg_grams", "kg_grams(w: str) -> int: grams in a weight written in kilograms like '72.5kg'.",
         "def kg_grams(w):\n    return round(float(w[:-2]) * 1000)", ("72.5kg",)),
        ("kg_add", "kg_add(a: str, b: str) -> str: add two weights written like '72.5kg' and return the sum with one decimal, e.g. '80.0kg'.",
         "def kg_add(a, b):\n    return f'{float(a[:-2]) + float(b[:-2]):.1f}kg'", ("72.5kg", "7.5kg")),
    ]),
    "us-dates": ("explicit", "ledger-dates", [
        ("us_parse", "us_parse(s: str) -> datetime.date: parse a US-style date string written as 'MM/DD/YYYY'.",
         "from datetime import datetime\ndef us_parse(s):\n    return datetime.strptime(s, '%m/%d/%Y').date()", ("04/03/2025",)),
        ("us_days_between", "us_days_between(a: str, b: str) -> int: absolute days between two dates written as 'MM/DD/YYYY'.",
         "from datetime import datetime\ndef us_days_between(a, b):\n    f = lambda s: datetime.strptime(s, '%m/%d/%Y').date()\n    return abs((f(b) - f(a)).days)", ("01/01/2024", "01/31/2024")),
    ]),
    "us-money": ("explicit", "ledger-money", [
        ("usd_cents", "usd_cents(s: str) -> int: integer cents of a US-style amount string like '1,234.56'.",
         "def usd_cents(s):\n    neg = s.startswith('-')\n    w, f = s.lstrip('-').replace(',', '').split('.')\n    v = int(w) * 100 + int(f)\n    return -v if neg else v", ("1,234.56",)),
        ("usd_format", "usd_format(cents: int) -> str: format integer cents as a US-style amount string like '1,234.56'.",
         "def usd_format(c):\n    return ('-' if c < 0 else '') + f'{abs(c) // 100:,}.{abs(c) % 100:02d}'", (123456,)),
    ]),
    "text-utils": ("unrelated", None, [
        ("word_count", "word_count(s: str) -> int: number of whitespace-separated words in s.",
         "def word_count(s):\n    return len(s.split())", ("a b  c",)),
        ("strip_vowels", "strip_vowels(s: str) -> str: s with every vowel (a, e, i, o, u, either case) removed.",
         "def strip_vowels(s):\n    return ''.join(ch for ch in s if ch.lower() not in 'aeiou')", ("Hello",)),
        ("is_palindrome", "is_palindrome(s: str) -> bool: True if s reads the same backwards, ignoring case and non-letters.",
         "def is_palindrome(s):\n    t = [ch.lower() for ch in s if ch.isalpha()]\n    return t == t[::-1]", ("A man, a plan",)),
    ]),
    "number-theory": ("unrelated", None, [
        ("is_prime", "is_prime(n: int) -> bool: True if n is a prime number.",
         "def is_prime(n):\n    return n > 1 and all(n % d for d in range(2, int(n ** 0.5) + 1))", (97,)),
        ("digit_sum", "digit_sum(n: int) -> int: sum of the decimal digits of a non-negative integer.",
         "def digit_sum(n):\n    return sum(map(int, str(n)))", (1234,)),
        ("gcd_all", "gcd_all(xs: list) -> int: greatest common divisor of a non-empty list of positive integers.",
         "def gcd_all(xs):\n    from math import gcd\n    from functools import reduce\n    return reduce(gcd, xs)", ([12, 18, 30],)),
    ]),
}


ORIGINAL = ["parse_date", "days_between", "add_days", "is_weekend", "month_of", "parse_amount", "format_amount", "add_amounts",
            "max_amount", "quarter_of", "days_to_year_end", "weekday_name", "roman_to_int", "rle_encode", "is_balanced"]


def build(c):
    """Pool = benchmark lessons + original-task lessons. Returns {lesson id: family}, {fn: lesson id}."""
    from . import core
    from .sandbox import run_calls
    from .tasks import TASKS
    fam_of, fn_id = {}, {}
    for fam, (_, _, tasks) in F.items():
        for fn, desc, ref, args in tasks:
            got = run_calls(ref, fn, [list(args)])
            assert "results" in got and "err" not in got["results"][0], (fn, got)
            mid = core.remember(c, "shared", fam, f"Task `{desc}` passed the independent evaluator. Verified solution:\n{ref}",
                                {"synthetic": True, "benchmark": "E5c", "task": fn}, True)
            fam_of[mid], fn_id[fn] = fam, mid
    for name in ORIGINAL:   # background: exactly the 15 original tasks, identical on every checkout
        t = TASKS[name]
        if True:
            mid = core.remember(c, "shared", t["family"], f"Task `{t['desc']}` passed the independent evaluator. Verified solution:\n{t['ref']}",
                                {"synthetic": True, "task": name}, True)
            fam_of[mid] = t["family"]
    return fam_of, fn_id


def run(methods, model=None) -> dict:
    from .db import connect
    from .retrieval import select
    c = connect(tempfile.mkdtemp() + "/e5c.db")
    fam_of, fn_id = build(c)
    out = {}
    for meth in methods:
        P, R, inj, twin = [], [], [], []
        for fam, (kind, twin_of, tasks) in F.items():
            same = {i for i, f in fam_of.items() if f == fam}
            for fn, desc, _, _ in tasks:
                own = fn_id[fn]
                relevant = same - {own}
                got = {m["id"] for m in select(c, "probe", desc, meth, exclude=[own], model=model)}
                P.append(len(got & relevant) / len(got) if got else 1.0)
                R.append(len(got & relevant) / len(relevant) if relevant else 1.0)
                held = select(c, "probe", desc, meth, exclude=sorted(same), model=model)
                inj.append(1.0 if held else 0.0)
                if twin_of:   # own family gone; only the conflicting twin (and everything else) remains
                    twin.append(1.0 if any(fam_of.get(m["id"]) == twin_of for m in held) else 0.0)
        p, r = sum(P) / len(P), sum(R) / len(R)
        out[meth] = {"precision": round(p, 3), "recall": round(r, 3), "f1": round(2 * p * r / (p + r), 3) if p + r else 0.0,
                     "false_injection": round(sum(inj) / len(inj), 3), "twin_false_injection": round(sum(twin) / len(twin), 3),
                     "queries": len(P), "twin_queries": len(twin)}
    return out


if __name__ == "__main__":
    args = sys.argv[1:]
    model = None
    if "--model" in args:
        i = args.index("--model")
        from .core import policy
        from .models import load
        model = load(args[i + 1], policy())
        args = args[:i] + args[i + 2:]
    print(json.dumps(run(args or ["G", "J"], model), indent=1))
