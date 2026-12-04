"""A tiny Sigma matcher so rules can be unit-tested against sample events.

Supports: exact/wildcard values, contains, startswith, endswith, 'all' modifier,
lists (OR), maps (AND), and conditions with and/or/not, parentheses,
'1 of x*', 'all of x*', '1 of them', 'all of them'.
It does NOT support regex, aggregations or keyword searches (it raises).
"""
import re
from fnmatch import fnmatchcase

KEYWORDS = {"and", "or", "not", "True", "False"}


def _field_matches(event, key, expected):
    field, *mods = key.split("|")
    lowered = {k.lower(): v for k, v in event.items()}
    value = lowered.get(field.lower())
    expected_list = expected if isinstance(expected, list) else [expected]

    if expected_list == [None]:
        return value is None
    if value is None:
        return False
    unsupported = set(mods) - {"contains", "startswith", "endswith", "all"}
    if unsupported:
        raise NotImplementedError(f"modifier(s) not supported by test matcher: {unsupported}")

    value = str(value).lower()

    def one(exp):
        exp = str(exp).lower()
        if "contains" in mods:
            return exp in value
        if "startswith" in mods:
            return value.startswith(exp)
        if "endswith" in mods:
            return value.endswith(exp)
        return fnmatchcase(value, exp)

    results = [one(e) for e in expected_list]
    return all(results) if "all" in mods else any(results)


def _selection_matches(event, selection):
    if isinstance(selection, dict):
        return all(_field_matches(event, k, v) for k, v in selection.items())
    if isinstance(selection, list) and all(isinstance(s, dict) for s in selection):
        return any(_selection_matches(event, s) for s in selection)
    raise NotImplementedError("keyword selections are not supported by test matcher")


def event_matches(detection, event):
    """Return True if the event would trigger the Sigma detection block."""
    detection = dict(detection)
    condition = detection.pop("condition")
    if isinstance(condition, list):
        raise NotImplementedError("multiple conditions are not supported")
    if "|" in condition:
        raise NotImplementedError("aggregation conditions are not supported")
    results = {name: _selection_matches(event, sel) for name, sel in detection.items()}

    def quantifier(m):
        q, pattern = m.group(1), m.group(2)
        names = list(results) if pattern == "them" else [n for n in results if fnmatchcase(n, pattern)]
        vals = [results[n] for n in names]
        return str(all(vals) if q == "all" else any(vals))

    expr = re.sub(r"\b(1|all) of ([\w*]+)", quantifier, condition)
    expr = re.sub(r"\b[A-Za-z_]\w*\b",
                  lambda m: m.group(0) if m.group(0) in KEYWORDS else str(results[m.group(0)]),
                  expr)
    if not re.fullmatch(r"[\sTrueFalsandotn()]+", expr):
        raise ValueError(f"unsafe condition expression: {expr!r}")
    return bool(eval(expr, {"__builtins__": {}}, {}))  # only True/False/and/or/not/()
