# How it works

```mermaid
flowchart LR
    A[Write Sigma rule<br/>+ test cases] --> B[Pull request]
    B --> C[CI: lint, unit test,<br/>convert to KQL]
    C -->|pass| D[Review and merge]
    D --> E[Deploy workflow<br/>OIDC login to Azure]
    E --> F[Sentinel scheduled<br/>analytics rules]
    F --> G[Alerts / incidents]
```

## The pieces
| Piece | Where | Job |
|-------|-------|-----|
| Sigma rules | `rules/` | Vendor-neutral detection logic, the source of truth |
| Test cases | `tests/cases/` | Sample events that must (or must not) trigger each rule |
| Linter | `dac/validate.py` | Enforces required fields, UUIDs, ATT&CK tags, test case presence |
| Test matcher | `dac/matcher.py` | Evaluates Sigma logic against sample events |
| Converter | `dac/convert.py` | pySigma + Kusto backend turn Sigma into KQL and a Sentinel rule payload |
| Deployer | `dac/deploy.py` | Calls the Sentinel REST API; idempotent (same Sigma UUID = update) |
| Config | `configs/sentinel.yml` | Severity and schedule per Sigma level |
| Workflows | `.github/workflows/` | `ci.yml` checks PRs; `deploy.yml` ships main |

## Design decisions
- **Sigma UUID = Sentinel rule ID.** Re-running a deploy updates rules instead of duplicating them.
- **Marker in the description.** `--prune` only deletes rules carrying `[Managed by detection-as-code]`, so hand-made portal rules are safe.
- **No stored credentials.** GitHub OIDC federated credential plus a least-privilege role.
- **Tests before deploy.** The deploy workflow re-runs lint and tests, so a bad rule cannot ship even if CI was skipped.
- **Table mapping.** The Azure Monitor pipeline maps `process_creation` to `SecurityEvent` (event 4688). To target Defender XDR or Sysmon tables, swap the pipeline in `dac/convert.py`.

## Ideas to extend it
- Add entity mappings (Host, Account) to the payload for better incidents
- Add Sysmon or Defender XDR variants using other pySigma pipelines
- Add a rule-coverage report mapped to the ATT&CK matrix
- Replay Atomic Red Team tests in a lab and record which rules fire
