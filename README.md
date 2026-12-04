# Detection as Code for Microsoft Sentinel

Write detections as **Sigma rules in Git**, test them automatically, convert them to **KQL**, and deploy them to **Microsoft Sentinel** with GitHub Actions. Every change is reviewed, tested and versioned like software.

![CI](https://github.com/Amaalim1/detection-as-code/actions/workflows/ci.yml/badge.svg)

## Why
Detections edited by hand in a portal have no history, no review and no tests. This repo fixes that:

- **Version control**: who changed what, when, and why
- **Peer review**: rules go through pull requests
- **Automated testing**: each rule must catch an attack sample and ignore a benign one
- **Repeatable deploys**: merge to `main` and Sentinel updates itself

## Flow
```mermaid
flowchart LR
    A[Write Sigma rule<br/>+ test cases] --> B[Pull request]
    B --> C[CI: lint, unit test,<br/>convert to KQL]
    C -->|pass| D[Review and merge]
    D --> E[Deploy workflow<br/>OIDC login to Azure]
    E --> F[Sentinel scheduled<br/>analytics rules]
```

## Repo layout
```
detection-as-code/
├── rules/windows/          # Sigma rules (source of truth)
├── tests/
│   ├── cases/              # true/false positive events per rule
│   └── test_rules.py       # pytest runner
├── dac/                    # Python toolkit
│   ├── validate.py         #   lint rules
│   ├── matcher.py          #   evaluate Sigma against sample events
│   ├── convert.py          #   Sigma -> KQL + Sentinel payload
│   └── deploy.py           #   push to Sentinel REST API
├── configs/sentinel.yml    # severity + schedule per level
├── .github/workflows/      # ci.yml (PRs) and deploy.yml (main)
└── docs/                   # setup, writing rules, design
```

## Quick start (5 minutes, no Azure needed)
```bash
git clone https://github.com/Amaalim1/detection-as-code.git
cd detection-as-code
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt

make all                  # lint + unit tests + convert
cat build/kql/proc_creation_encoded_powershell.kql
python -m dac deploy --dry-run
```

Example output (Sigma becomes KQL):
```kql
SecurityEvent
| where (NewProcessName endswith "\\powershell.exe" or NewProcessName endswith "\\pwsh.exe")
  and (CommandLine contains " -enc " or CommandLine contains " -encodedcommand " or CommandLine contains " -ec ")
```

## Included detections
| Rule | Level | ATT&CK |
|------|-------|--------|
| Suspicious Encoded PowerShell Command Line | high | T1059.001 |
| Certutil Used To Download A File | high | T1105 |
| Defender Real-Time Protection Disabled Via PowerShell | high | T1562.001 |
| Scheduled Task Created Via Schtasks | medium | T1053.005 |
| Local User Account Created Via Net Command | medium | T1136.001 |
| Whoami Used For Privilege Or Group Discovery | low | T1033 |

## Commands
| Command | What it does |
|---------|--------------|
| `make validate` | Lint all rules |
| `make test` | Run detection unit tests |
| `make convert` | Build `build/kql/*.kql` and `build/sentinel/*.json` |
| `python -m dac deploy --dry-run` | Preview a deploy |
| `python -m dac deploy --prune` | Deploy and remove managed rules deleted from Git |

## Connect it to Azure
Follow [docs/azure-setup.md](docs/azure-setup.md). It covers the OIDC app registration, role assignment and GitHub secrets, and ends with a working auto-deploy.

## Add your own rule
See [docs/writing-rules.md](docs/writing-rules.md). In short: copy a rule, new UUID, ATT&CK tags, add test cases, run `make all`, open a PR.

## How it works
See [docs/how-it-works.md](docs/how-it-works.md) for the design decisions.

## Limitations
- Rules target the `SecurityEvent` table (event 4688). Command-line auditing must be enabled.
- The test matcher covers common Sigma features only (no regex or aggregations).
- Deployment uses the Sentinel REST API version set in `dac/deploy.py`.

## License
MIT
