"""Shared helpers: paths, rule loading, ATT&CK tag parsing."""
from pathlib import Path
import re
import yaml

ROOT = Path(__file__).resolve().parent.parent
RULES_DIR = ROOT / "rules"
CASES_DIR = ROOT / "tests" / "cases"
BUILD_DIR = ROOT / "build"
CONFIG_FILE = ROOT / "configs" / "sentinel.yml"

# Sigma tactic tag -> Sentinel tactic name
TACTICS = {
    "reconnaissance": "Reconnaissance",
    "resource_development": "ResourceDevelopment",
    "initial_access": "InitialAccess",
    "execution": "Execution",
    "persistence": "Persistence",
    "privilege_escalation": "PrivilegeEscalation",
    "defense_evasion": "DefenseEvasion",
    "credential_access": "CredentialAccess",
    "discovery": "Discovery",
    "lateral_movement": "LateralMovement",
    "collection": "Collection",
    "command_and_control": "CommandAndControl",
    "exfiltration": "Exfiltration",
    "impact": "Impact",
}
TECHNIQUE_RE = re.compile(r"^attack\.(t\d{4})(?:\.(\d{3}))?$")


def rule_files():
    """All Sigma rule files, sorted for stable output."""
    return sorted(RULES_DIR.rglob("*.yml"))


def load_yaml(path):
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f)


def case_file_for(rule_path):
    return CASES_DIR / rule_path.name


def parse_tags(tags):
    """Return (tactics, techniques) in Sentinel format from Sigma tags."""
    tactics, techniques = [], []
    for tag in tags or []:
        tag = tag.lower()
        name = tag.removeprefix("attack.")
        if name in TACTICS and TACTICS[name] not in tactics:
            tactics.append(TACTICS[name])
        m = TECHNIQUE_RE.match(tag)
        if m and m.group(1).upper() not in techniques:
            techniques.append(m.group(1).upper())
    return tactics, techniques
