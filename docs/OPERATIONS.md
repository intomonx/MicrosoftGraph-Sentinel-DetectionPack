# v2.0 operational safeguards and correlation

## Single resource tenant boundary

The existing analytics pack assumes one Entra resource tenant per Log Analytics workspace. Several source tables lack resource-tenant IDs. A direct cross-tenant join may falsely attribute activity. New MG88/89/96/97 use tenant plus typed target keys; older rules and optional sources still require isolation. The live `deploy.py` helper now requires `--resource-tenant-id` when validating/applying and checks 14 days of Graph data for exactly that tenant, with no missing resource-tenant fields. It refuses an empty/mixed/unknown sample even when ordinary connector preflight is skipped. This is a historical check, not an ongoing guarantee. Monitor [tenant boundary](../operations/03-tenant-boundary.kql) and block deployments to shared workspaces until each source is reliably partitioned. Do not bypass the guard via direct deployment.

```bash
python3 deploy.py --subscription SUB --resource-group RG --workspace WS --resource-tenant-id TENANT_GUID --rule MG86 --validate
```

## Repeated alert handling

The normalizer deduplicates Graph records by tenant/request ID, while overlapping event windows retain late evidence. Do not globally suppress a rule after one alert or force all actors into one incident. The optional generated aggregate enables **AlertPerResult** and **Selected** incident grouping using `GraphRepeatKey=SHA256(rule ID|resource tenant|representative RequestId)` and a 3-hour grouping window, with within-execution key deduplication. This reduces repeated incidents for the same representative request, not all repeated alerts. A later representative request in an aggregate may have another key; separate rules intentionally have different keys. Defender incident correlation behavior, the per-execution alert cap and volume must be tested. Keep ordinary templates as default.

```bash
python3 export_pack.py --format repeat-group
# exports/deploy-repeat-group.json; all rules remain disabled.
```

Review the generated aggregate against existing rule IDs before deploying: it updates the same rules and would otherwise overwrite custom grouping. Use Azure provider validation first. The generated query drops missing tenant IDs in this optional profile. Do not deploy to a mixed-tenant workspace. Strict exactly-once alerts require durable incident state, late-arrival design and replay policy; this pack intentionally does not claim that guarantee.

## Scoring, health and baselines

[Operations catalogue](../operations/README.md) provides 13 read-only KQL queries, including the eight requested extra sources, Graph ingestion health, duplicate measurement, token/field coverage and a 30/60/90-day baseline. Score = high-impact claim 25 + sensitive write 25 + risk high 30 or medium 15 + differing valid token IP 15 + Graph CA failure 10; priority >=70 High, >=40 Medium. Weights are engineering defaults, not probability, and require calibration. Missing enrichment is unknown, not safe. Do not automatically downgrade the base severity or close evidence-poor incidents. Baselines need actual retention and stable app inventory. Use summary/hunting for >14 days, not scheduled rules.

For health alerting, measure quiet business windows and late-arrival patterns; configure sustained staleness and connector health alerts outside this pack where appropriate. Missing table retrieval is a separate operational failure; zero event count can be normal. Use [health query](../operations/01-log-health.kql) with an approved monitoring schedule or validate the separate disabled [health ARM template](../operations/health-template.json). Watchlist owners should maintain emergency users, agent objects and approved subscriptions alongside existing policy inventories. Keep deny/allow entries specific, versioned, owned and reviewed; never broadly suppress privileged activity.

## New fields and native sources

Graph ConditionalAccessStatus, UniqueTokenId, Wids, IdentityProvider, ClientRequestId, ApiVersion and DurationMs are documented, but their population varies. Measure [coverage](../operations/13-field-coverage.kql) before use. SignInActivityId remains the documented sign-in token join; do not silently substitute UniqueTokenId, which has a separately documented purpose. ClientRequestId can be client controlled; Wids are directory role claims, not proof of role use; API version and latency are context, not malicious evidence. No raw token or delta token is exported by these operational queries.

The additional user/workload risk events, provisioning, CloudAppEvents, UEBA, endpoint and SecurityAlert pivots require their respective sources. Endpoint Graph request attribution is device and user/time association, not HTTP-level proof. Use native tables only when available to the Sentinel workspace, not simply because Defender can query them.

## Workbook, playbook and CI

- [Workbook](../workbook/README.md): optional read-only investigation views.
- [Playbook](../playbook/README.md): disabled managed-identity incident enrichment candidate, with optional aggregate comment. No automatic containment.
- [CI workflow](../.github/workflows/validate.yml): offline generation consistency, structure and synthetic regression checks; no live credentials required.
- [Coverage matrix](COVERAGE.md): 100 IDs, MITRE mapping, source dependencies and residual gaps.
- Run [live query validation](../live_validate.py) separately in an approved workspace; no live Kusto compiler or Azure provider was used in this repository review.

References: [ingestion delay](https://learn.microsoft.com/en-us/azure/sentinel/ingestion-delay), [scheduled rule grouping](https://learn.microsoft.com/en-us/azure/sentinel/scheduled-rules-overview), [alert-rule ARM](https://learn.microsoft.com/en-us/azure/templates/microsoft.securityinsights/2024-03-01/alertrules), [Graph telemetry](https://learn.microsoft.com/en-us/graph/microsoft-graph-activity-logs-overview), [agent logs](https://learn.microsoft.com/en-us/entra/agent-id/sign-in-audit-logs-agents).
