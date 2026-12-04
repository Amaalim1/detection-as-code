"""Convert Sigma rules to KQL and to Microsoft Sentinel analytics-rule payloads."""
import json
from sigma.collection import SigmaCollection
from sigma.backends.kusto import KustoBackend
from sigma.pipelines.azuremonitor import azure_monitor_pipeline

from .common import rule_files, load_yaml, parse_tags, BUILD_DIR, CONFIG_FILE


def build_all():
    """Write build/kql/*.kql and build/sentinel/*.json. Returns list of summaries."""
    cfg = load_yaml(CONFIG_FILE)
    backend = KustoBackend(azure_monitor_pipeline())   # maps Sigma fields -> SecurityEvent table
    kql_dir, payload_dir = BUILD_DIR / "kql", BUILD_DIR / "sentinel"
    kql_dir.mkdir(parents=True, exist_ok=True)
    payload_dir.mkdir(parents=True, exist_ok=True)

    summaries = []
    for path in rule_files():
        text = path.read_text(encoding="utf-8")
        meta = load_yaml(path)
        queries = backend.convert(SigmaCollection.from_yaml(text))
        if len(queries) != 1:
            raise RuntimeError(f"{path.name}: expected 1 query, got {len(queries)}")
        query = queries[0]

        tactics, techniques = parse_tags(meta["tags"])
        level = meta["level"]
        schedule = cfg["schedule"][level]
        payload = {
            "kind": "Scheduled",
            "properties": {
                "displayName": meta["title"],
                "description": f"{meta['description']} {cfg['marker']}",
                "severity": cfg["severity"][level],
                "enabled": cfg["enabled"],
                "query": query,
                "queryFrequency": schedule["frequency"],
                "queryPeriod": schedule["period"],
                "triggerOperator": "GreaterThan",
                "triggerThreshold": 0,
                "suppressionDuration": "PT1H",
                "suppressionEnabled": False,
                "tactics": tactics,
                "techniques": techniques,
            },
        }
        stem = path.stem
        (kql_dir / f"{stem}.kql").write_text(query + "\n", encoding="utf-8")
        # The Sigma UUID is the Sentinel rule ID, so re-deploys update instead of duplicate.
        (payload_dir / f"{meta['id']}.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")
        summaries.append({"file": path.name, "id": meta["id"], "title": meta["title"],
                          "level": level, "tactics": tactics, "techniques": techniques})
    return summaries
