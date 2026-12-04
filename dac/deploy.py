"""Deploy built payloads to Microsoft Sentinel through the Azure Resource Manager REST API.

Auth uses DefaultAzureCredential: `az login` locally, or azure/login (OIDC) in GitHub Actions.
"""
import json
import os
import requests
from azure.identity import DefaultAzureCredential

from .common import BUILD_DIR, CONFIG_FILE, load_yaml

API_VERSION = "2023-02-01"
ARM = "https://management.azure.com"


def _base_url(sub, rg, ws):
    return (f"{ARM}/subscriptions/{sub}/resourceGroups/{rg}/providers/"
            "Microsoft.OperationalInsights/workspaces/"
            f"{ws}/providers/Microsoft.SecurityInsights/alertRules")


def deploy(subscription, resource_group, workspace, dry_run=False, prune=False):
    payloads = sorted((BUILD_DIR / "sentinel").glob("*.json"))
    if not payloads:
        raise SystemExit("Nothing to deploy. Run `python -m dac convert` first.")
    marker = load_yaml(CONFIG_FILE)["marker"]
    base = _base_url(subscription, resource_group, workspace)

    headers = {"Content-Type": "application/json"}
    if not dry_run:
        token = DefaultAzureCredential().get_token(f"{ARM}/.default").token
        headers["Authorization"] = f"Bearer {token}"

    local_ids = set()
    for p in payloads:
        rule_id, body = p.stem, json.loads(p.read_text())
        local_ids.add(rule_id)
        title = body["properties"]["displayName"]
        if dry_run:
            print(f"[dry-run] would PUT {title} ({rule_id})")
            continue
        r = requests.put(f"{base}/{rule_id}", params={"api-version": API_VERSION},
                         headers=headers, json=body, timeout=60)
        if not r.ok:
            raise SystemExit(f"FAILED {title}: {r.status_code} {r.text}")
        print(f"deployed: {title} ({rule_id})")

    if prune:
        # Only touches rules that carry OUR marker, never rules created by hand in the portal.
        if dry_run:
            print("[dry-run] prune skipped (needs live API access)")
            return
        r = requests.get(base, params={"api-version": API_VERSION}, headers=headers, timeout=60)
        r.raise_for_status()
        for item in r.json().get("value", []):
            desc = item.get("properties", {}).get("description", "") or ""
            if marker in desc and item["name"] not in local_ids:
                d = requests.delete(f"{base}/{item['name']}", params={"api-version": API_VERSION},
                                    headers=headers, timeout=60)
                d.raise_for_status()
                print(f"pruned: {item['properties'].get('displayName')} ({item['name']})")


def from_env():
    names = ["AZURE_SUBSCRIPTION_ID", "AZURE_RESOURCE_GROUP", "AZURE_WORKSPACE_NAME"]
    missing = [n for n in names if not os.environ.get(n)]
    if missing:
        raise SystemExit(f"Set these environment variables: {', '.join(missing)}")
    return [os.environ[n] for n in names]
