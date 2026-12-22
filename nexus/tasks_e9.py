"""E9 held-out task families (same schema as tasks.TASKS, plus a public `sample` args tuple per task).

Families:
  survey-grid    hidden convention (learn task parse_gridref) + 3 transfer tasks
  plain-coords   explicit 'x=<x>;y=<y>' format: same kind of data as survey-grid, different format
  lab-volumes    hidden convention (learn task parse_volume) + 3 transfer tasks
  metric-volumes explicit '<mL>.<uuu> mL' format: same kind of data as lab-volumes, different format
  list-utils     no data-format convention
"""

# shortcut: helpers are duplicated as ref-string prelude and as python gens; keep them in sync by hand.
_GRID = ("def _n(t):\n    return -int(t[:-1]) if t.endswith(\"'\") else int(t)\n"
         "def _w(v):\n    return f\"{-v}'\" if v < 0 else str(v)\n"
         "def _parse(s):\n    a, b = s.split('@')\n    return (_n(b), _n(a))\n"
         "def _fmt(x, y):\n    return _w(y) + '@' + _w(x)\n")

_VOL = ("def _parse(s):\n    rem, ml = s.split('|')\n    return int(ml) * 1000 + int(rem)\n"
        "def _fmt(ul):\n    return f'{ul % 1000:03d}|{ul // 1000}'\n")

_ML = ("def _parse(s):\n    ml, ul = s[:-3].split('.')\n    return int(ml) * 1000 + int(ul)\n"
       "def _fmt(ul):\n    return f'{ul // 1000}.{ul % 1000:03d} mL'\n")


def _w(v):
    return f"{-v}'" if v < 0 else str(v)


def _coord(r):
    return r.choice([0, r.randrange(-9, 10), r.randrange(-999, 1000), r.randrange(-99999, 100000)])


def _grid(r):
    x, y = _coord(r), _coord(r)
    return _w(y) + "@" + _w(x)


def _xy(r):
    return f"x={_coord(r)};y={_coord(r)}"


def _ul(r):
    return r.choice([0, r.randrange(0, 1000), r.randrange(0, 100000), r.randrange(0, 10 ** 8)])


def _vol(r):
    u = _ul(r)
    return f"{u % 1000:03d}|{u // 1000}"


def _ml(r):
    u = _ul(r)
    return f"{u // 1000}.{u % 1000:03d} mL"


TASKS_E9 = {
    # ---- survey-grid (hidden convention) ------------------------------------------------
    "parse_gridref": dict(family="survey-grid", learn=True,
        desc="parse_gridref(s: str) -> tuple: parse a grid reference written in this survey office's grid reference notation into an (x, y) tuple of ints.",
        ref=_GRID + "def parse_gridref(s):\n    return _parse(s)",
        gen=lambda r: (_grid(r),), feedback=("12@7",), examples=[("4@19",), ("6'@0",)], sample=("250'@38",)),
    "gridref_distance": dict(family="survey-grid",
        desc="gridref_distance(a: str, b: str) -> int: Manhattan distance |dx| + |dy| between two grid references in this survey office's grid reference notation.",
        ref=_GRID + "def gridref_distance(a, b):\n    (x1, y1), (x2, y2) = _parse(a), _parse(b)\n    return abs(x1 - x2) + abs(y1 - y2)",
        gen=lambda r: (_grid(r), _grid(r)), feedback=("3@1", "0@0"), sample=("14@2'", "9@30")),
    "shift_gridref": dict(family="survey-grid",
        desc="shift_gridref(s: str, dx: int, dy: int) -> str: move a grid reference (this survey office's grid reference notation) by dx in x and dy in y, and return it in the same notation.",
        ref=_GRID + "def shift_gridref(s, dx, dy):\n    x, y = _parse(s)\n    return _fmt(x + dx, y + dy)",
        gen=lambda r: (_grid(r), r.randrange(-500, 500), r.randrange(-500, 500)), feedback=("2@5", -10, 1), sample=("40@7'", 3, -50)),
    "closest_gridref": dict(family="survey-grid",
        desc="closest_gridref(refs: list) -> str: from a list of grid references in this survey office's grid reference notation, return (unchanged) the one with the smallest |x| + |y|; on ties, the earliest.",
        ref=_GRID + "def closest_gridref(refs):\n    return min(refs, key=lambda s: sum(map(abs, _parse(s))))",
        gen=lambda r: ([_grid(r) for _ in range(r.randrange(1, 6))],), feedback=(["1@50", "20@2", "5'@5'"],),
        sample=(["300@1", "8@90'", "77'@2"],)),
    # ---- plain-coords (explicit twin of survey-grid) ------------------------------------
    "parse_xy": dict(family="plain-coords",
        desc="parse_xy(s: str) -> tuple: parse a point written as 'x=<x>;y=<y>' (ints, '-' for negatives, e.g. 'x=7;y=-12') into an (x, y) tuple of ints.",
        ref="def parse_xy(s):\n    a, b = s.split(';')\n    return (int(a[2:]), int(b[2:]))",
        gen=lambda r: (_xy(r),), feedback=("x=7;y=-12",), sample=("x=-250;y=38",)),
    "xy_distance": dict(family="plain-coords",
        desc="xy_distance(a: str, b: str) -> int: Manhattan distance |dx| + |dy| between two points written as 'x=<x>;y=<y>' (ints, '-' for negatives).",
        ref="def xy_distance(a, b):\n    p = lambda s: [int(t[2:]) for t in s.split(';')]\n    (x1, y1), (x2, y2) = p(a), p(b)\n    return abs(x1 - x2) + abs(y1 - y2)",
        gen=lambda r: (_xy(r), _xy(r)), feedback=("x=1;y=3", "x=0;y=0"), sample=("x=-2;y=14", "x=30;y=9")),
    "shift_xy": dict(family="plain-coords",
        desc="shift_xy(s: str, dx: int, dy: int) -> str: move a point written as 'x=<x>;y=<y>' (ints, '-' for negatives) by (dx, dy) and return it in the same 'x=<x>;y=<y>' format.",
        ref="def shift_xy(s, dx, dy):\n    a, b = s.split(';')\n    return f'x={int(a[2:]) + dx};y={int(b[2:]) + dy}'",
        gen=lambda r: (_xy(r), r.randrange(-500, 500), r.randrange(-500, 500)), feedback=("x=5;y=2", -10, 1), sample=("x=-7;y=40", 3, -50)),
    # ---- lab-volumes (hidden convention) ------------------------------------------------
    "parse_volume": dict(family="lab-volumes", learn=True,
        desc="parse_volume(s: str) -> int: parse a sample volume written in this lab's volume notation into integer microlitres.",
        ref=_VOL + "def parse_volume(s):\n    return _parse(s)",
        gen=lambda r: (_vol(r),), feedback=("250|3",), examples=[("007|12",), ("500|0",)], sample=("040|96",)),
    "format_volume": dict(family="lab-volumes",
        desc="format_volume(ul: int) -> str: write a non-negative integer number of microlitres in this lab's volume notation.",
        ref=_VOL + "def format_volume(ul):\n    return _fmt(ul)",
        gen=lambda r: (_ul(r),), feedback=(3250,), sample=(1205,)),
    "total_volume": dict(family="lab-volumes",
        desc="total_volume(xs: list) -> str: sum a list of sample volumes in this lab's volume notation and return the total in the same notation (empty list -> zero).",
        ref=_VOL + "def total_volume(xs):\n    return _fmt(sum(map(_parse, xs)))",
        gen=lambda r: ([_vol(r) for _ in range(r.randrange(0, 6))],), feedback=(["900|1", "200|0"],), sample=(["125|4", "875|10", "003|0"],)),
    "largest_volume": dict(family="lab-volumes",
        desc="largest_volume(xs: list) -> str: return (unchanged) the largest volume from a non-empty list of volumes in this lab's volume notation; on ties, the earliest.",
        ref=_VOL + "def largest_volume(xs):\n    return max(xs, key=_parse)",
        gen=lambda r: ([_vol(r) for _ in range(r.randrange(1, 6))],), feedback=(["999|1", "000|2", "500|1"],), sample=(["750|3", "100|20", "999|9"],)),
    # ---- metric-volumes (explicit twin of lab-volumes) ----------------------------------
    "parse_ml": dict(family="metric-volumes",
        desc="parse_ml(s: str) -> int: parse a volume written as '<millilitres>.<three-digit microlitres> mL' (e.g. '3.250 mL') into integer microlitres.",
        ref=_ML + "def parse_ml(s):\n    return _parse(s)",
        gen=lambda r: (_ml(r),), feedback=("3.250 mL",), sample=("96.040 mL",)),
    "format_ml": dict(family="metric-volumes",
        desc="format_ml(ul: int) -> str: write a non-negative integer number of microlitres as '<millilitres>.<three-digit microlitres> mL' (e.g. 3250 -> '3.250 mL').",
        ref=_ML + "def format_ml(ul):\n    return _fmt(ul)",
        gen=lambda r: (_ul(r),), feedback=(7,), sample=(1205,)),
    "total_ml": dict(family="metric-volumes",
        desc="total_ml(xs: list) -> str: sum volumes written as '<millilitres>.<three-digit microlitres> mL' and return the total in that format (empty list -> '0.000 mL').",
        ref=_ML + "def total_ml(xs):\n    return _fmt(sum(map(_parse, xs)))",
        gen=lambda r: ([_ml(r) for _ in range(r.randrange(0, 6))],), feedback=(["1.900 mL", "0.200 mL"],), sample=(["4.125 mL", "10.875 mL"],)),
    # ---- list-utils (no convention) -----------------------------------------------------
    "chunk_list": dict(family="list-utils",
        desc="chunk_list(xs: list, n: int) -> list: split xs into consecutive sublists of length n (n >= 1); the last may be shorter.",
        ref="def chunk_list(xs, n):\n    return [xs[i:i + n] for i in range(0, len(xs), n)]",
        gen=lambda r: ([r.randrange(-50, 50) for _ in range(r.randrange(0, 15))], r.randrange(1, 6)), feedback=([1, 2, 3, 4, 5], 2), sample=([9, 8, 7], 5)),
    "interleave": dict(family="list-utils",
        desc="interleave(a: list, b: list) -> list: alternate elements a[0], b[0], a[1], b[1], ...; when one list runs out, append the rest of the other.",
        ref="def interleave(a, b):\n    out = []\n    for i in range(max(len(a), len(b))):\n        out += a[i:i + 1] + b[i:i + 1]\n    return out",
        gen=lambda r: ([r.randrange(100) for _ in range(r.randrange(0, 7))], [r.randrange(100) for _ in range(r.randrange(0, 7))]),
        feedback=([1, 2, 3], ["a"]), sample=([0, 0], [5, 6, 7, 8])),
    "dedupe_ordered": dict(family="list-utils",
        desc="dedupe_ordered(xs: list) -> list: remove repeated elements, keeping the first occurrence of each and the original order.",
        ref="def dedupe_ordered(xs):\n    return list(dict.fromkeys(xs))",
        gen=lambda r: ([r.randrange(0, r.choice([2, 5, 30])) for _ in range(r.randrange(0, 15))],), feedback=([3, 1, 3, 2, 1],), sample=([5, 5, 5],)),
}
