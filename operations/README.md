# Optional operations and native correlation queries

Each KQL file is standalone and intended for read-only hunting or monitoring. Use a single resource-tenant Sentinel workspace with Analytics table access and sufficient retention. The files are not additional analytic rule deployments; no log source is automatically enabled.

| File | Purpose |
|---|---|
| [01](01-log-health.kql) | Graph freshness, latency, null identifiers and tenant visibility |
| [02](02-duplicate-requests.kql) | Duplicate request ID measurement |
| [03](03-tenant-boundary.kql) | Reject ambiguous/mixed resource tenant data |
| [04](04-long-baseline.kql) | Choose 30/60/90-day history using completed days |
| [05](05-graph-risk-priority.kql) | Explainable analyst prioritization; not probability |
| [06](06-user-risk-events.kql) | Specific Entra user risk events |
| [07](07-workload-risk-events.kql) | Service principal risk events |
| [08](08-provisioning-context.kql) | Provisioning context |
| [09](09-cloud-app-context.kql) | Defender for Cloud Apps OAuth/client evidence |
| [10](10-ueba-context.kql) | Sentinel UEBA / IdentityInfo correlation |
| [11](11-endpoint-network-process.kql) | DeviceInfo bridge and MDE process/network data |
| [12](12-security-alert-context.kql) | Sentinel SecurityAlert typed account evidence |
| [13](13-field-coverage.kql) | Validate underused Graph fields and token-field population |

**Correlation caveat:** these enrichments use explicit identity, device, target and time bounds, but are not all exact token or transaction associations. Multiple matching events are useful evidence, not necessarily duplicated Graph requests. Avoid using UPN, IP, process name or app display name alone as attribution. Inspect raw source IDs in approved workspace access. Some sources have no resource tenant field; the single-resource-tenant check is mandatory.

**Health:** schedule a controlled monitoring query over 24h and alert on sustained stale data only after establishing expected traffic. Missing tables, zero traffic and unavailable connectors must be handled separately. Do not assume zero rows implies security. For long history, run as hunting or an approved summary job with adequate retention, not a 90-day scheduled analytics rule. For lower cost, project only required fields and precompute curated baselines. Do not deploy these queries as automatic containment.

**Optional monitor deployment:** [health-template.json](health-template.json) is a separate disabled low-severity health alert (not included in the 100 security rules or bulk exports). It uses the health query, runs hourly, and does not create an incident by default. Validate normal traffic, table existence and query access before enabling; tune thresholds to the tenant and route to operations. Missing table or failed ingestion connector must additionally be monitored using platform health.
