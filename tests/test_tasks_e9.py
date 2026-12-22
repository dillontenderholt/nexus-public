"""E9 benchmark sanity: every ref runs on generated/public inputs; hidden conventions are not the obvious reading."""
import random
import unittest

from nexus.tasks_e9 import TASKS_E9

SEEDS = (1, 2, 3)


def _fn(name):
    g = {}
    exec(TASKS_E9[name]["ref"], g)
    return g[name]


def _cases(name):
    t = TASKS_E9[name]
    cases = [t["feedback"], t["sample"], *t.get("examples", [])]
    for seed in SEEDS:
        rng = random.Random(seed)
        cases += [t["gen"](rng) for _ in range(60)]
    return cases


# Plausible wrong readings of the hidden conventions.
def _wrong_gridref(s):  # x first, primes still read as negatives
    n = lambda t: -int(t[:-1]) if t.endswith("'") else int(t)
    a, b = s.split("@")
    return (n(a), n(b))


def _wrong_volume(s):  # left part read as millilitres
    a, b = s.split("|")
    return int(a) * 1000 + int(b)


WRONG = {"parse_gridref": _wrong_gridref, "parse_volume": _wrong_volume}
OUT_TYPES = (int, str, bool, list, tuple)


class TestTasksE9(unittest.TestCase):
    def test_schema(self):
        for name, t in TASKS_E9.items():
            with self.subTest(name):
                self.assertTrue(t["desc"].startswith(name + "("))
                self.assertIn(f"def {name}(", t["ref"])
                self.assertIsInstance(t["feedback"], tuple)
                self.assertIsInstance(t["sample"], tuple)
                if t.get("learn"):
                    self.assertEqual(len(t["examples"]), 2)
        fams = {}
        for t in TASKS_E9.values():
            fams.setdefault(t["family"], []).append(t)
        self.assertEqual(len(fams), 5)
        self.assertEqual(sum(any(t.get("learn") for t in ts) for ts in fams.values()), 2)

    def test_refs_run_deterministically(self):
        for name in TASKS_E9:
            f = _fn(name)
            for args in _cases(name):
                with self.subTest(name=name, args=args):
                    v = f(*args)
                    self.assertIsInstance(v, OUT_TYPES)
                    self.assertEqual(repr(v), repr(_fn(name)(*args)))

    def test_hidden_descs_do_not_leak_convention(self):
        for name, t in TASKS_E9.items():
            if t["family"] in ("survey-grid", "lab-volumes"):
                self.assertNotRegex(t["desc"], r"\d['@|]|['@|]\d")  # no notation literal in the desc

    def test_wrong_interpretation_disagrees(self):
        for name, wrong in WRONG.items():
            with self.subTest(name):
                self.assertTrue(TASKS_E9[name].get("learn"))
                f = _fn(name)
                cases = _cases(name)
                diff = sum(repr(f(*a)) != repr(wrong(*a)) for a in cases)
                self.assertGreaterEqual(diff / len(cases), 0.5, f"{name}: {diff}/{len(cases)}")

    def test_round_trips(self):
        g, v = _fn("parse_gridref"), _fn("parse_volume")
        s, fv = _fn("shift_gridref"), _fn("format_volume")
        rng = random.Random(9)
        for _ in range(200):
            (ref,) = TASKS_E9["parse_gridref"]["gen"](rng)
            self.assertEqual(s(ref, 0, 0), ref)
            (vol,) = TASKS_E9["parse_volume"]["gen"](rng)
            self.assertEqual(fv(v(vol)), vol)
        self.assertEqual(g("12@7"), (7, 12))
        self.assertEqual(v("250|3"), 3250)


if __name__ == "__main__":
    unittest.main()
