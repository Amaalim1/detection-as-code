# Writing a new rule

## 1. Copy a template
Copy any file in `rules/windows/` and give it a `lowercase_snake_case.yml` name.

## 2. Fill the required fields
| Field | Rule |
|-------|------|
| `id` | New UUID (`python -c "import uuid;print(uuid.uuid4())"`). Never reuse or change it: it is the Sentinel rule ID. |
| `status` | `experimental`, `test` or `stable` |
| `tags` | At least one tactic (`attack.execution`) and one technique (`attack.t1059.001`) |
| `level` | `low`, `medium`, `high`, `critical`. Controls severity and how often the query runs (`configs/sentinel.yml`) |
| `falsepositives` | What legitimate activity could trigger it |

## 3. Detection logic cheatsheet
```yaml
detection:
  selection:                 # map = AND between fields
    Image|endswith: '\x.exe' # list = OR between values
  filter_known_good:
    ParentImage|endswith: '\good.exe'
  condition: selection and not filter_known_good
```
Modifiers: `contains`, `startswith`, `endswith`, `all` (every value must match).

## 4. Add test cases
Create `tests/cases/<same file name>.yml`:
```yaml
true_positives:
  - description: what the attack looks like
    event: { Image: 'C:\x.exe', CommandLine: 'x.exe -bad' }
false_positives:
  - description: normal activity that must NOT alert
    event: { Image: 'C:\x.exe', CommandLine: 'x.exe -good' }
```
Use Sigma field names (`Image`, `CommandLine`), not KQL names.

## 5. Check locally
```bash
make all            # validate, test, convert
cat build/kql/<your_rule>.kql
```

## 6. Open a pull request
CI runs on the PR. After review and merge, the deploy workflow pushes it to Sentinel.

## Test matcher limits
`dac/matcher.py` supports contains/startswith/endswith/all, wildcards, lists, and `and/or/not` conditions with `1 of` / `all of`. It does not support regex, aggregations (`count()`), or keyword-only rules. Test those directly in Sentinel.
