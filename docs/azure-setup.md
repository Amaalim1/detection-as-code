# Azure setup (one time)

Goal: let GitHub Actions deploy rules to your Sentinel workspace **without storing a password**, using OpenID Connect (OIDC).

## 0. Prerequisites
- A Log Analytics workspace with Microsoft Sentinel enabled
- Windows security events flowing into the `SecurityEvent` table (Windows Security Events via AMA connector)
- **Process creation auditing with command line** turned on, otherwise event 4688 has no `CommandLine` and these rules will never fire:
  - Audit Process Creation = Success
  - Include command line in process creation events = Enabled
- Azure CLI installed and logged in: `az login`

## 1. Set variables
```bash
SUB=$(az account show --query id -o tsv)
RG=<your-resource-group>
REPO=<github-user>/detection-as-code
```

## 2. Create an app registration for GitHub
```bash
APP_ID=$(az ad app create --display-name dac-github-deploy --query appId -o tsv)
az ad sp create --id $APP_ID
```

## 3. Trust your repo (federated credential)
The `subject` must match the GitHub **environment** used by `deploy.yml` (`production`).
```bash
az ad app federated-credential create --id $APP_ID --parameters '{
  "name": "github-production",
  "issuer": "https://token.actions.githubusercontent.com",
  "subject": "repo:'$REPO':environment:production",
  "audiences": ["api://AzureADTokenExchange"]
}'
```

## 4. Give it least-privilege access
```bash
az role assignment create --assignee $APP_ID \
  --role "Microsoft Sentinel Contributor" \
  --scope /subscriptions/$SUB/resourceGroups/$RG
```

## 5. Add GitHub secrets and variables
Repo -> Settings -> Secrets and variables -> Actions

| Type | Name | Value |
|------|------|-------|
| Secret | `AZURE_CLIENT_ID` | `$APP_ID` |
| Secret | `AZURE_TENANT_ID` | `az account show --query tenantId -o tsv` |
| Secret | `AZURE_SUBSCRIPTION_ID` | `$SUB` |
| Variable | `AZURE_RESOURCE_GROUP` | your resource group |
| Variable | `AZURE_WORKSPACE_NAME` | your Log Analytics workspace name |

## 6. Create the `production` environment
Repo -> Settings -> Environments -> New environment -> `production`.
Optional: add yourself as a required reviewer so every deploy needs a click.

## Deploy by hand (optional)
```bash
az login
export AZURE_SUBSCRIPTION_ID=$SUB AZURE_RESOURCE_GROUP=$RG AZURE_WORKSPACE_NAME=<workspace>
python -m dac convert
python -m dac deploy --dry-run    # preview
python -m dac deploy              # real deploy
```

## Troubleshooting
| Symptom | Likely cause |
|---------|--------------|
| `AADSTS70021 no matching federated identity` | `subject` in step 3 does not match repo or environment name |
| `AuthorizationFailed` | Role not assigned at the right scope (step 4) |
| Rule deploys but never alerts | Command-line auditing is off, or the `SecurityEvent` table is empty |
| `400` on a rule | Check `build/sentinel/<id>.json`; API version is set in `dac/deploy.py` |
