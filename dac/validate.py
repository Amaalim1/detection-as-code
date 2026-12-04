"""Rule linting: required fields, unique IDs, ATT&CK tags, test cases, Sigma syntax."""
import re
import uuid
from sigma.collection import SigmaCollection

from .common import rule_files, load_yaml, case_file_for

REQUIRED = ["title", "id", "status", "description", "author", "date",
            "logsource", "detection", "falsepositives", "level", "tags"]
LEVELS = {"informational", "low", "medium", "high", "critical"}
STATUSES = {"stable", "test", "experimental", "deprecated", "unsupported"}
NAME_RE = re.compile(r"^[a-z0-9_]+\.yml$")


def validate_all():
    """Return a list of human-readable error strings (empty list = all good)."""
    errors, seen_ids = [], {}
    for path in rule_files():
        name = path.name
        if not NAME_RE.match(name):
            errors.append(f"{name}: file name must be lowercase_snake_case.yml")
        try:
            rule = load_yaml(path)
        except Exception as exc:  # bad YAML
            errors.append(f"{name}: invalid YAML ({exc})")
            continue

        for key in REQUIRED:
            if not rule.get(key):
                errors.append(f"{name}: missing required field '{key}'")

        # ID must be a UUID and unique across the repo
        rid = str(rule.get("id", ""))
        try:
            uuid.UUID(rid)
        except ValueError:
            errors.append(f"{name}: id '{rid}' is not a valid UUID")
        if rid in seen_ids:
            errors.append(f"{name}: duplicate id (also used by {seen_ids[rid]})")
        seen_ids[rid] = name

        if rule.get("level") not in LEVELS:
            errors.append(f"{name}: level must be one of {sorted(LEVELS)}")
        if rule.get("status") not in STATUSES:
            errors.append(f"{name}: status must be one of {sorted(STATUSES)}")

        # Must map to ATT&CK: at least one tactic and one technique tag
        tags = [str(t).lower() for t in rule.get("tags") or []]
        if not any(re.match(r"^attack\.t\d{4}", t) for t in tags):
            errors.append(f"{name}: needs an ATT&CK technique tag, e.g. attack.t1059.001")
        if not any(t.startswith("attack.") and not re.match(r"^attack\.t\d{4}", t) for t in tags):
            errors.append(f"{name}: needs an ATT&CK tactic tag, e.g. attack.execution")

        # Every rule needs a test case file
        if not case_file_for(path).exists():
            errors.append(f"{name}: missing test cases at tests/cases/{name}")

        # Let pySigma check the real Sigma syntax
        try:
            coll = SigmaCollection.from_yaml(path.read_text(encoding="utf-8"), collect_errors=True)
            for r in coll.rules:
                for err in r.errors:
                    errors.append(f"{name}: sigma error: {err}")
        except Exception as exc:
            errors.append(f"{name}: sigma parse failure ({exc})")
    return errors
