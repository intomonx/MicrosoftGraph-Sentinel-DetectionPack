"""Generate the concise coverage matrix without duplicating rule queries."""
import json,collections
from pathlib import Path
P=Path(__file__).resolve().parent
rules=json.loads((P/'manifest.json').read_text())
counts=collections.Counter(t for r in rules for t in r['tactics'])
out=['# Detection coverage and residual gaps\n\nAll candidate ATT&CK mappings are indicative and require analyst validation; a technique count is not measured coverage percentage. All rule IDs link to the detailed README. Operational pivots are not additional analytics rules.\n\n## ATT&CK tactics\n\n| Tactic | Candidate count |\n|---|---:|']
for tactic,n in sorted(counts.items()):out.append(f'| {tactic} | {n} |')
out+=['\n## Matrix\n','| ID | Severity | ATT&CK technique(s) | Additional dependencies |','|---|---|---|---|']
for r in rules:
    out.append(f"| {r['id']} | {r['severity']} | {', '.join(r['techniques']) or 'Context dependent'} | {', '.join(r['sources'][1:]) or 'Graph only'} |")
out+=['\nSee the [rule catalogue](../README.md#rule-catalogue-and-kql-links) for the explanation and links for each ID.\n','''## Residual coverage register

| Gap | v2.0 action | Status |
|---|---|---|
| Live KQL and ARM validation | Read-only getschema helper; provider validation using deploy helper | Requires authorised tenant |
| Duplicate alerts | Optional same-rule/tenant/representative-request grouping, health and duplicate metrics | Partial; no exactly-once guarantee |
| Multi-tenant data | Fail-closed historical tenant guard; tenant-aware new joins | Single-tenant boundary; not multi-tenant safe |
| Ingestion health | Freshness/lag/null metrics and workbook | Configure tenant-specific health alerts |
| App-specific allowlists | Reviewed watchlists for subscription clients, emergency users and agents; maintain other inventories | Tenant population required |
| 30/60/90-day baselines | Long-history hunting query | Adequate retention and tuning required |
| Risk-based prioritization | Explainable analyst scoring query | Calibration required; static severity retained |
| ATT&CK matrix | Indicative per-rule mapping | Not measured attack coverage |
| CI validation | Offline GitHub workflow | Provider execution still external |
| Workbook/playbook | Optional templates, managed identity; disabled playbook | Provider, permissions and trigger test required |
| Request-body and callback visibility | Require audit or curated inventory; avoid unsupported claims | Intrinsic Graph metadata limitation |
| Other resource tenants | Never infer remote-tenant activity from local telemetry | Intrinsic visibility limitation |
| Exact downstream operation/result | Use native audit, typed targets, time and token links where populated | Source-dependent |
| Full detection efficacy | Regression fixtures and analyst testing plan | Real tenant test required |

No deployment, role assignment, connector configuration or incident action occurred during development.
''']
(P/'docs'/'COVERAGE.md').write_text('\n'.join(out)+'\n')
