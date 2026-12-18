# Microsoft Graph activity logs — detection engineering pack

**Version:** 2.1.0 | **Documentation date:** 2026-12-19 | **Target:** Microsoft Sentinel scheduled analytics rules (Azure Monitor / Log Analytics)

> Status: **engineering candidates, disabled by default**. This pack implements 100 proposed use cases from the preceding catalogue. It is not a Microsoft-maintained rule collection and is not certified or tenant-tested. There are 100 separate ARM templates, with an aggregate export available on demand; review the [engineering audit report](REVIEW.md) before using a rule. A deployment can create or update analytics rules but does not enable collection, install connectors, create watchlists, or establish permission to access data. Do not deploy blindly to production. Some low-coverage correlations intentionally require the matching audit event; a missing match is not evidence that a behavior did not occur.

## Contents

- [Architecture and prerequisites](#architecture-and-prerequisites)
- [Native correlation model](#native-correlation-model)
- [Deployment and testing](#deployment-and-testing)
- [Rule catalogue and KQL links](#rule-catalogue-and-kql-links)
- [Additional native correlation pivots](#additional-native-correlation-pivots)
- [Operations and expanded correlations](docs/OPERATIONS.md)
- [Coverage and known gaps](docs/COVERAGE.md)
- [References](#references)

### Directory layout

```text
README.md                    Operational documentation, all 100 explanations and KQL links
manifest.json                Machine-readable rule inventory and metadata
queries/MG01.kql ... MG100.kql
correlations/MG01.kql ... MG100.kql  Full detection + token-linked sign-in investigator
templates/MG01.json ... MG100.json   Individual ARM deployments
export_pack.py                     Generate ARM, CSV, Markdown and optional hunting KQL
parameters.example.json             Existing workspace parameter example
deploy.py                           Optional guarded Azure CLI deployment helper
watchlists/                         Seven example inventory CSVs + setup notes
validate.py                         Local structure/inventory checker
validation-report.txt               Offline checks and limitations
REVIEW.md                           Review history and rule-by-rule findings
schema-snapshot.json                Published source column names/types, date and provenance
test_review.py                      Offline source contracts and synthetic regression cases
live_validate.py                    Opt-in query validation in your Azure workspace
docs/CORRELATION-CATALOG.md         Redirect to the consolidated catalogue
review_rules.py                     Reproducible v1.1 corrections
extended_rules.py                   15 additional v2.0 candidate rules
operations/                         Native pivots, scoring, health and baselines
pivots/                             Six focused investigation queries
checks/                             Typed KQL analyzer and synthetic route test
workbook/                           Sentinel investigation workbook
playbook/                           Opt-in managed identity enrichment workflow
.github/workflows/                  Offline regression CI
build.py                            Reproducible source generator
```

## Architecture and prerequisites

1. Enable Microsoft Entra **MicrosoftGraphActivityLogs** diagnostic export to a Sentinel-enabled Log Analytics workspace. Entra ID P1/P2, the appropriate administrator role and an Azure destination are needed. Monitor Azure data costs; Graph can be high volume.
2. For correlation, configure interactive/non-interactive sign-ins, service principal and managed identity sign-ins, Entra directory audit logs, and risk logs as licensed. ADFS sign-ins are optional. Use Microsoft 365 connector/Purview auditing for OfficeActivity where needed.
3. Deploy Defender products and their Sentinel integration/raw-event streaming if using IdentityInfo, DeviceInfo, AlertInfo, AlertEvidence, UrlClickEvents or EmailEvents. Enable UEBA for Sentinel IdentityInfo. Verify that each table and required columns are queryable **from the actual scheduled rule workspace**, not merely in Defender advanced hunting. OAuthAppInfo is Defender app-governance telemetry; MG25 now uses a configured native Sentinel watchlist populated from reviewed app inventory rather than presuming that Defender-only table exists in Log Analytics.
4. Configure Azure Activity export from relevant subscriptions, Intune diagnostic export where MG77–78 are needed, and threat intelligence ingestion for MG80.
5. Import the optional watchlists described in `watchlists/` with alias matching the file stem and SearchKey set to the Key column. Populate real organization values and remove the dummy row.
6. Use an Analytics table plan and appropriate retention for required joins and lookbacks. Query access to tables in Defender XDR alone does not make them available to a Sentinel ARM scheduled rule. Risk/activity inventory or audit operation coverage can vary with licensing and feature configuration.

**Data boundary:** A single Entra resource tenant per workspace is assumed. Before live deployment, the helper requires the expected resource tenant ID and refuses mixed or unconfirmed Graph tenant data. Do not deploy directly to a shared multi-tenant workspace. The Graph `AadTenantId` is the Entra tenant; `TenantId` commonly identifies the workspace. When multiple tenants share a workspace, partition every correlation by the appropriate resource tenant identifier; never use an object/app ID or token alone for cross-tenant attribution. The rule pack is intentionally not configured for cross-workspace queries. Requests with absent RequestId or actor key are excluded. Every detection deduplicates Graph rows by resource tenant and request ID before counting; high-volume tenants should profile the query cost.

**Threat semantics:** A successful 2xx status means API accepted/success response, not necessarily completion of asynchronous operations. A request path identifies the API endpoint, not full body content. Roles and scopes are token claims, not proof that each claim was used. For sensitive directory mutations and sharing actions, audit modifiedProperties or workload records are required to verify actual target and new values.

### Native correlation model

| Graph field | Other source / field | Meaning / limitation |
|---|---|---|
| SignInActivityId | SigninLogs / noninteractive / SP / MI / ADFS: UniqueTokenIdentifier | Exact token, case-sensitive; missing sign-in can be normal for first-party traffic. |
| SignInActivityId | OfficeActivity.AppAccessContext.UniqueTokenId | Same token across workload; not a per-request record join. |
| SessionId | Sign-in SessionId; OfficeActivity.AppAccessContext.AADSessionId | Same root auth session; many tokens and operations. |
| UserId | SigninLogs.UserId, IdentityInfo.AccountObjectId, CloudAppEvents.AccountObjectId, AlertEvidence.AccountObjectId | Same directory object in tenant; compare time and event role. |
| ServicePrincipalId | SP sign-in ServicePrincipalId; AADRiskyServicePrincipals.Id; OAuthAppInfo.ServicePrincipalId | Same tenant-local workload object. |
| AppId | OAuthAppInfo.OAuthAppId; CloudAppEvents.OAuthAppId; SP sign-in AppId | OAuth client app ID (not app registration object GUID or numeric MCAS application ID). |
| DeviceId | DeviceInfo.AadDeviceId | Bridge to Defender endpoint device ID from DeviceInfo.DeviceId. |
| UserId/AppId/SP ID | AuditLogs.InitiatedBy / TargetResources | Actor or target match; parse target type/modifiedProperties and use time bounds. |
| Sign-in CorrelationId | AADUserRiskEvents.CorrelationId / AADServicePrincipalRiskEvents.CorrelationId | Link risk event to auth; then token to Graph where available. |
| IPAddress | Sign-in IP, network or threat intelligence IP | Heuristic or indicator association; NAT, proxy and cloud egress complicate attribution. |
| RequestId | GraphAPIAuditEvents.RequestId when identical | API request-level cross-surface reference; do not assume equivalence with generic AuditLogs.CorrelationId. |
| OperationId | Other Graph requests in a batch | Batch membership, not unique child request. |
| ResponseSizeBytes | Data volume | Approximate response size, not proof of exfiltration or exact file bytes. |
| TokenIssuedAt | Token issue time | Compare to revoke, credential rotation and session lifecycle. |
| Location | Graph serving region | NOT client geolocation. Derive geo from IP or authentication location. |

All individual detection queries retain a representative Graph event (for aggregated rules, generally the most recent event) with TimeGenerated, UserId, AppId, ServicePrincipalId, IPAddress, SignInActivityId, SessionId, RequestId and other native attributes. Per-rule correlation files reproduce the full detection and enrich that representative event with token-linked authentication. For aggregations this is not the authentication context of every contributing request: pivot back to the full contributing window as needed. A left-outer auth join retains unmatched Graph evidence.

### Scheduling, noise and privacy

- 30-minute frequency and 3-hour recent Graph window are uniform starting values. Longer query periods (1/2/7/14 days) make audit, identity snapshots and baselines available. The queries explicitly filter each source. 14 days is the initial scheduled analytics lookback limit; longer historical inventories need a managed summary or hunting workflow outside these templates.
- Delivery commonly takes up to 30 minutes and occasionally up to two hours. A 3-hour overlap is intentional. Measure ingestion delays by source. Overlaps can re-alert: the templates create one alert per execution and leave cross-execution incident grouping disabled to avoid merging unrelated multi-actor alerts. Each execution can still repeat results due to overlap; configure deduplication/grouping after tenant review. Adjust to your operational model and test volume before enabling. Do not restrict every correlation to ingestion_time() alone because late arrival on the right side can suppress a real correlation.
- Baseline rules exclude the current three-hour window. Active-bucket averages are an initial sensitivity choice; normal business hours, holiday effects and sparse app histories affect results. Tune on at least 14 days of data, and use approved maintenance windows, app owners, expected workloads and network ranges. Buckets can split activity at boundaries.
- Keep alerts disabled until dependency and behavioral review. Sentinel supports High, Medium, Low, Informational (not Critical); candidate Critical cases use High. MITRE mappings are indicative, not proof of a technique. Request URIs may contain sensitive identifiers or parameters. Restrict query output permissions; templates attach selected IDs, not entire raw URIs as custom alert details.
- `isfuzzy=true` in sign-in unions allows missing optional tables when at least one resolves. Other dependent tables are required by their rule. Rules using a watchlist must have the alias present. Native schema/event name validation is mandatory. Never turn an absent log source into a silent allow or deny signal.
- OfficeActivity correlations require token-bearing workload rows. Purview operations are aggregated or absent for some APIs/licensing; Graph-only evidence and manually validated actor/time pivots can recover partial visibility, but have weaker confidence.

### Deployment and testing

**Access:** use a least-privileged identity with approved Sentinel analytics-rule write permissions and Log Analytics query permissions. Confirm the existing workspace is Sentinel-enabled, the correct subscription is selected, and your change ticket is approved. The files do not create connectors or modify security policies. v1.1 keeps rule IDs identical to the original release to support intentional updates. These deployments are incremental and update the same per-rule deterministic GUID in the same workspace on redeploy; review before overwriting local tuning.

**1. Inspect one candidate.** Open the query and rule explanation; copy `queries/MG01.kql` into the workspace Logs UI. Run with the time scope matching the rule's queryPeriod. Use available test telemetry and approved simulations in a sandbox; inspect actual result columns, false positives, empty tokens/targets and representative request IDs. Run its `correlations/MG01.kql` for context. Confirm prerequisite table coverage first. Example latency check:

```kusto
MicrosoftGraphActivityLogs
| where TimeGenerated > ago(1d)
| extend DelaySeconds=datetime_diff("second",ingestion_time(),TimeGenerated)
| summarize Events=count(), P50=percentile(DelaySeconds,50), P95=percentile(DelaySeconds,95), P99=percentile(DelaySeconds,99)
```

**2. Validate ARM resource shape for one rule (still disabled).** Azure CLI examples assume an already authenticated CLI in the correct subscription and existing workspace/resource group:

```bash
az account show --query "{subscription:id,tenant:tenantId}"
az deployment group validate --resource-group "$RG" --template-file templates/MG01.json --parameters workspaceName="$WORKSPACE" enabled=false
az deployment group create --resource-group "$RG" --mode Incremental --template-file templates/MG01.json --parameters workspaceName="$WORKSPACE" enabled=false
```

Alternatively use Azure Portal **Deploy a custom template** and load a file. ARM validation verifies deployment structure, not detection semantics or query effectiveness. Run `python live_validate.py --help` for opt-in query-surface checks. The `deploy.py` helper lists the exact commands by default; opt in to validation or apply explicitly. It does not run any command unless `--validate` or `--apply` is supplied. It will not enable all rules.

**3. Start small.** Deploy a tested subset, review incidents and costs, then manually enable after change approval. For one validated rule only, set `enabled=true` explicitly in its template parameters or enable through Sentinel. Applying a disabled template again can disable an existing enabled rule.

**4. Optional full deployment.** Generate the aggregate ARM and/or CSV inventory locally from the maintained individual files. Bulk exports are no longer checked in as duplicate data. No Azure action is performed by the exporter.

```bash
python3 export_pack.py --format all
# exports/deploy-all.json
# exports/manifest.csv
# exports/MicrosoftGraph-KQL-Catalog-v2.1.md
```

The generated `exports/deploy-all.json` contains all 100 rules and defaults to disabled. Do not deploy it unless the entire pack's dependencies are confirmed available; provider/query checks may reject missing dependencies even when disabled. Individual templates are recommended for tenant-specific selection. No tenant has been accessed or altered during creation of this pack.

**5. Confirm and monitor.** In Sentinel Analytics, confirm installed names and state, validate schemas, run a small authorized test, verify alert entity mappings and grouping. Review disabled rules and gaps. Export current templates before modifying deployed rules.

### Recommended priority

First validate rules MG01–05, MG09–10, MG13–17, MG21, MG39–42, MG46–49, MG55–56, MG58, MG63, MG68 and MG73. Start with token/session or confirmed audit evidence; baseline behavioral volume before production. In-app governance built-in detections cover suspicious Graph mail/data/Teams activity and credential-change anomalies; correlate their alerts rather than treating independent detections as entirely separate incidents.

<a id="rule-catalogue-and-full-kql"></a>
## Rule catalogue and KQL links

Each rule has exactly one maintained detection KQL file, one self-contained native authentication correlation KQL file, and one individual ARM template. Open the linked files for complete, ready-to-copy queries. The template embeds the detection as required by ARM; that representation and the self-contained correlation are intentionally retained. No query body is copied into the per-rule Markdown sections. Additional native event joins already present in detection KQL are described in each rationale and source dependency list.

**Common validation:** inspect matched request ID, actor/token and source-specific event; confirm operation/target; test a known benign and approved positive case. Do not enable a rule if a query fails, a dependency is absent, or the signal cannot be distinguished from expected activity.

**Common authentication enrichment:** each correlation file joins the representative Graph row's case-sensitive `SignInActivityId` to the native sign-in token. Unmatched Graph rows are retained and labelled. See [the shared enrichment KQL](#a-shared-authentication-enrichment-used-in-every-per-rule-correlation-file). Optional auth enrichment requires at least one Entra sign-in source; `Watchlist:` marks tenant-configured data, not a log table.

**Duplicate data versus complementary signals:** the 100 detection queries are distinct (no exact duplicates after whitespace/comment normalization). Some can legitimately alert on the same incident: MG01–03 look at different token/IP attributes; MG13/MG15/MG58 distinguish consent, volume and mail sending; MG22/MG61 distinguish priority mailbox novelty from workload-confirmed access; MG51/MG52/MG54 distinguish read volume, mailbox breadth and attachments; MG63/MG64 distinguish request count from response bytes; MG23/MG83 distinguish app-only from general volume spikes. Choose and tune complementary rules in your tenant; these are not interchangeable duplicates. All 100 rules use request-ID deduplication within a query. Overlapping scheduled executions can still repeat alerts, and complementary rules can signal the same activity; tenant-level incident handling must verify stable entities and time windows before grouping.

### Identity and token abuse

[MG01](#mg01) · [MG02](#mg02) · [MG03](#mg03) · [MG04](#mg04) · [MG05](#mg05) · [MG06](#mg06) · [MG07](#mg07) · [MG08](#mg08) · [MG09](#mg09) · [MG10](#mg10) · [MG11](#mg11) · [MG12](#mg12)

<a id="mg01"></a>
#### MG01 — Same access token used from multiple IPs

- **Severity / schedule:** High | frequency `PT30M` | query period `PT3H` | disabled by default.
- **ATT&CK:** CredentialAccess; T1528, T1550 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Exact same token; abuse inference heuristic.
- **Detection rationale:** Find a token that made successful calls from at least two distinct IPs within 30 minutes; the representative request is the latest one.
- **Tuning / false positives / coverage:** Exclude known proxy egress pools and distributed service infrastructure; consider ASN and network type before escalating.
- **Analyst investigation:** Compare token issuance IP, client, device, and user agent; verify whether both IPs are expected.
- **Files:** [ARM JSON](templates/MG01.json) · [Detection KQL](queries/MG01.kql) · [Native authentication correlation KQL](correlations/MG01.kql).

<a id="mg02"></a>
#### MG02 — Graph IP differs from token issuance IP

- **Severity / schedule:** Medium | frequency `PT30M` | query period `P7D` | disabled by default.
- **ATT&CK:** CredentialAccess; T1550 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [SigninLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs), [AADNonInteractiveUserSignInLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadnoninteractiveusersigninlogs), [AADServicePrincipalSignInLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadserviceprincipalsigninlogs), [AADManagedIdentitySignInLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadmanagedidentitysigninlogs), [ADFSSignInLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/adfssigninlogs).
- **Evidence and correlation confidence:** Exact token; IP mismatch heuristic.
- **Detection rationale:** Compare successful API caller IP with the authentication IP for exactly the same token.
- **Tuning / false positives / coverage:** Tune for trusted egress, proxy/NAT, on-behalf-of flows and mobile network changes.
- **Analyst investigation:** Inspect authentication and Graph IP reputation, token claims, and device context.
- **Files:** [ARM JSON](templates/MG02.json) · [Detection KQL](queries/MG02.kql) · [Native authentication correlation KQL](correlations/MG02.kql).

<a id="mg03"></a>
#### MG03 — Same token observed in multiple countries

- **Severity / schedule:** High | frequency `PT30M` | query period `PT3H` | disabled by default.
- **ATT&CK:** CredentialAccess; T1550 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Exact token; geolocation heuristic.
- **Detection rationale:** IP-geolocate successful API calls and find distinct countries associated with one token; do not use the Graph serving-region field.
- **Tuning / false positives / coverage:** Validate geo-IP accuracy, corporate VPNs and regional proxies. Country mismatch is not physical impossible-travel proof.
- **Analyst investigation:** Compare issuance IP and countries, confirm whether VPN or travel explains the requests.
- **Files:** [ARM JSON](templates/MG03.json) · [Detection KQL](queries/MG03.kql) · [Native authentication correlation KQL](correlations/MG03.kql).

<a id="mg04"></a>
#### MG04 — Same session exhibits unusual client characteristics

- **Severity / schedule:** High | frequency `PT30M` | query period `PT3H` | disabled by default.
- **ATT&CK:** CredentialAccess; T1550 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Exact session; behavior heuristic.
- **Detection rationale:** Look for multiple nonempty user agents and IPs observed for one session inside a 30-minute bucket.
- **Tuning / false positives / coverage:** Known browser updates, mobile networks, Microsoft middle-tier services and application clients can generate legitimate changes.
- **Analyst investigation:** Pivot to noninteractive sign-ins by SessionId and compare device and authentication context.
- **Files:** [ARM JSON](templates/MG04.json) · [Detection KQL](queries/MG04.kql) · [Native authentication correlation KQL](correlations/MG04.kql).

<a id="mg05"></a>
#### MG05 — Risky sign-in followed by Graph access

- **Severity / schedule:** High | frequency `PT30M` | query period `P7D` | disabled by default.
- **ATT&CK:** InitialAccess; T1078 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [SigninLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs), [AADNonInteractiveUserSignInLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadnoninteractiveusersigninlogs).
- **Evidence and correlation confidence:** Exact token; risk-labelled authentication.
- **Detection rationale:** Join medium/high-risk successful sign-ins to successful API access using exact token identifier.
- **Tuning / false positives / coverage:** Filter to high-impact paths or high risk for lower volume.
- **Analyst investigation:** Review risk event type, sign-in details and downstream workload reads.
- **Files:** [ARM JSON](templates/MG05.json) · [Detection KQL](queries/MG05.kql) · [Native authentication correlation KQL](correlations/MG05.kql).

<a id="mg06"></a>
#### MG06 — Risky user accessing sensitive resources

- **Severity / schedule:** High | frequency `PT30M` | query period `P14D` | disabled by default.
- **ATT&CK:** Collection; T1114, T1213 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AADRiskyUsers](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadriskyusers).
- **Evidence and correlation confidence:** Identity match, not same transaction.
- **Detection rationale:** Use the latest identity protection snapshot and match active risk by Entra user object ID.
- **Tuning / false positives / coverage:** Ensure snapshots cover tenant users; prioritize high risk and sensitive workloads.
- **Analyst investigation:** Confirm risk remediation state and examine token/workload evidence.
- **Files:** [ARM JSON](templates/MG06.json) · [Detection KQL](queries/MG06.kql) · [Native authentication correlation KQL](correlations/MG06.kql).

<a id="mg07"></a>
#### MG07 — New IP address for established actor and app

- **Severity / schedule:** Medium | frequency `PT30M` | query period `P14D` | disabled by default.
- **ATT&CK:** InitialAccess; T1078 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Behavioral / heuristic.
- **Detection rationale:** Compare successful IP addresses with a 14-day history excluding the current three-hour window; require a prior established actor/app.
- **Tuning / false positives / coverage:** Use trusted network/ASN history and extend baselines where possible.
- **Analyst investigation:** Compare sign-in IP and device; inspect actor/app business purpose.
- **Files:** [ARM JSON](templates/MG07.json) · [Detection KQL](queries/MG07.kql) · [Native authentication correlation KQL](correlations/MG07.kql).

<a id="mg08"></a>
#### MG08 — Unfamiliar device accessing sensitive resources

- **Severity / schedule:** Medium | frequency `PT30M` | query period `P14D` | disabled by default.
- **ATT&CK:** InitialAccess; T1078 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [DeviceInfo](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/deviceinfo).
- **Evidence and correlation confidence:** Device ID match; novelty heuristic.
- **Detection rationale:** Require a new Entra device for a previously seen actor/app and enrich using latest Defender device inventory.
- **Tuning / false positives / coverage:** New corporate devices and re-enrollment are expected; inventory lag can leave enrichment empty.
- **Analyst investigation:** Check ownership, management state and authentication context.
- **Files:** [ARM JSON](templates/MG08.json) · [Detection KQL](queries/MG08.kql) · [Native authentication correlation KQL](correlations/MG08.kql).

<a id="mg09"></a>
#### MG09 — Phishing click followed by Graph access

- **Severity / schedule:** High | frequency `PT30M` | query period `P14D` | disabled by default.
- **ATT&CK:** InitialAccess; T1566 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [IdentityInfo](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/identityinfo), [UrlClickEvents](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/urlclickevents).
- **Evidence and correlation confidence:** User-object/time correlation.
- **Detection rationale:** A user with a permitted phishing/malicious URL click performs sensitive Graph access within six hours; map UPN to object ID via IdentityInfo.
- **Tuning / false positives / coverage:** Exclude sanctioned simulations; consider precise click and sign-in risk.
- **Analyst investigation:** Inspect message, click verdict and token correlation; identify accessed workload.
- **Files:** [ARM JSON](templates/MG09.json) · [Detection KQL](queries/MG09.kql) · [Native authentication correlation KQL](correlations/MG09.kql).

<a id="mg10"></a>
#### MG10 — Token theft alert followed by Graph access

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** CredentialAccess; T1528 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AlertInfo](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/alertinfo), [AlertEvidence](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/alertevidence).
- **Evidence and correlation confidence:** Entity and time correlation; not proof of same token.
- **Detection rationale:** Match impacted user in Defender token/session theft alerts to successful Graph calls within six hours of alert evidence time.
- **Tuning / false positives / coverage:** Alert title vocabulary varies; review tenant alert titles and evidence roles.
- **Analyst investigation:** Open original Defender alert and compare exact session/token where available.
- **Files:** [ARM JSON](templates/MG10.json) · [Detection KQL](queries/MG10.kql) · [Native authentication correlation KQL](correlations/MG10.kql).

<a id="mg11"></a>
#### MG11 — Pre-revocation token accesses Graph after grace period

- **Severity / schedule:** High | frequency `PT30M` | query period `P2D` | disabled by default.
- **ATT&CK:** Persistence; T1078 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs).
- **Evidence and correlation confidence:** User target + time + pre-change token issuance; grace-period heuristic.
- **Detection rationale:** Detect a successful Graph request using an access token issued before the latest recorded disable/revoke event, after a 60-minute grace period. Suppress if the latest observed state action is re-enable.
- **Tuning / false positives / coverage:** Account disabling and session revocation have different semantics; confirm token type, CAE support, revocation coverage and later account changes.
- **Analyst investigation:** Validate target account, revocation scope, Graph TokenIssuedAt, and legitimate policy changes.
- **Files:** [ARM JSON](templates/MG11.json) · [Detection KQL](queries/MG11.kql) · [Native authentication correlation KQL](correlations/MG11.kql).

<a id="mg12"></a>
#### MG12 — New user-agent for established app

- **Severity / schedule:** Medium | frequency `PT30M` | query period `P14D` | disabled by default.
- **ATT&CK:** InitialAccess; T1078 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Behavioral / heuristic.
- **Detection rationale:** Find successful user-agent values not observed for the same actor/app in the prior 14 days; require three historical active days.
- **Tuning / false positives / coverage:** Normalize browser version drift or compare product families; maintenance updates are common.
- **Analyst investigation:** Compare application version, device, authentication and workload access.
- **Files:** [ARM JSON](templates/MG12.json) · [Detection KQL](queries/MG12.kql) · [Native authentication correlation KQL](correlations/MG12.kql).

### OAuth and workload identities

[MG13](#mg13) · [MG14](#mg14) · [MG15](#mg15) · [MG16](#mg16) · [MG17](#mg17) · [MG18](#mg18) · [MG19](#mg19) · [MG20](#mg20) · [MG21](#mg21) · [MG22](#mg22) · [MG23](#mg23) · [MG24](#mg24) · [MG25](#mg25) · [MG26](#mg26)

<a id="mg13"></a>
#### MG13 — New OAuth consent followed by sensitive Graph access

- **Severity / schedule:** High | frequency `PT30M` | query period `P2D` | disabled by default.
- **ATT&CK:** Persistence; T1098 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs).
- **Evidence and correlation confidence:** Client SP/time; fallback typed target needs validation.
- **Detection rationale:** Identify sensitive successful access by the client service principal explicitly resolved from the preceding consent or grant.
- **Tuning / false positives / coverage:** Verify GrantMatchMethod and actual granted client SP; TargetResources[1] is used only for typed grant fallback. Approved onboarding can trigger.
- **Analyst investigation:** Review target SP, initiating user, granted permissions and workload audit.
- **Files:** [ARM JSON](templates/MG13.json) · [Detection KQL](queries/MG13.kql) · [Native authentication correlation KQL](correlations/MG13.kql).

<a id="mg14"></a>
#### MG14 — New service principal accesses data

- **Severity / schedule:** High | frequency `PT30M` | query period `P2D` | disabled by default.
- **ATT&CK:** Persistence; T1136 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs).
- **Evidence and correlation confidence:** Service principal identity/time.
- **Detection rationale:** Associate a successful service principal creation with later data requests by the same tenant-local object ID.
- **Tuning / false positives / coverage:** Exempt approved onboarding based on change ticket, not global app name.
- **Analyst investigation:** Inspect publisher/owner, consent and target data scopes.
- **Files:** [ARM JSON](templates/MG14.json) · [Detection KQL](queries/MG14.kql) · [Native authentication correlation KQL](correlations/MG14.kql).

<a id="mg15"></a>
#### MG15 — Admin consent followed by high-volume data access

- **Severity / schedule:** High | frequency `PT30M` | query period `P2D` | disabled by default.
- **ATT&CK:** Persistence, Collection; T1098, T1213 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs).
- **Evidence and correlation confidence:** Resolved client SP + parsed grant/time; admin scope inferred from explicit fields.
- **Detection rationale:** Match tenant-wide/admin grant or application-role assignment to client-SP sensitive access; require 100 distinct Graph requests.
- **Tuning / false positives / coverage:** Validate GrantPermissionText, consent scope and client SP. Tune 100 requests and exclude approved provisioning.
- **Analyst investigation:** Verify grant scope and onboarding purpose; inspect file/mail audit.
- **Files:** [ARM JSON](templates/MG15.json) · [Detection KQL](queries/MG15.kql) · [Native authentication correlation KQL](correlations/MG15.kql).

<a id="mg16"></a>
#### MG16 — New application secret used for Graph access

- **Severity / schedule:** High | frequency `PT30M` | query period `P2D` | disabled by default.
- **ATT&CK:** Persistence; T1098 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs), [AADServicePrincipalSignInLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadserviceprincipalsigninlogs).
- **Evidence and correlation confidence:** Exact key and token where populated.
- **Detection rationale:** Extract new credential key GUIDs from successful Entra audit changes with password/secret markers; match the sign-in credential key, then exact Graph token.
- **Tuning / false positives / coverage:** Check actual modifiedProperties format; password rotations are expected. Marker is tenant-schema dependent.
- **Analyst investigation:** Compare key ID with change ticket, token, and workload operations.
- **Files:** [ARM JSON](templates/MG16.json) · [Detection KQL](queries/MG16.kql) · [Native authentication correlation KQL](correlations/MG16.kql).

<a id="mg17"></a>
#### MG17 — New application certificate used for Graph access

- **Severity / schedule:** High | frequency `PT30M` | query period `P2D` | disabled by default.
- **ATT&CK:** Persistence; T1098 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs), [AADServicePrincipalSignInLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadserviceprincipalsigninlogs).
- **Evidence and correlation confidence:** Exact key and token where populated.
- **Detection rationale:** Match newly added certificate key GUIDs in Entra audit changes to workload sign-in key ID and Graph token.
- **Tuning / false positives / coverage:** Some audit records use Certificate or X509Certificate markers; inspect sample logs and adapt; exclude approved rotations.
- **Analyst investigation:** Validate certificate thumbprint, key ID, owner and token activity.
- **Files:** [ARM JSON](templates/MG17.json) · [Detection KQL](queries/MG17.kql) · [Native authentication correlation KQL](correlations/MG17.kql).

<a id="mg18"></a>
#### MG18 — Service principal owner change followed by data access

- **Severity / schedule:** High | frequency `PT30M` | query period `P2D` | disabled by default.
- **ATT&CK:** Persistence; T1098 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs).
- **Evidence and correlation confidence:** Target identity/time.
- **Detection rationale:** Look for owner changes on a calling service principal followed by successful sensitive Graph operations.
- **Tuning / false positives / coverage:** This matches SP object IDs only; owner changes targeting application object GUID require an app-object-to-SP inventory mapping.
- **Analyst investigation:** Verify actor, added owner and changes in app behavior.
- **Files:** [ARM JSON](templates/MG18.json) · [Detection KQL](queries/MG18.kql) · [Native authentication correlation KQL](correlations/MG18.kql).

<a id="mg19"></a>
#### MG19 — Dormant application resumes activity

- **Severity / schedule:** Medium | frequency `PT30M` | query period `P14D` | disabled by default.
- **ATT&CK:** Persistence; T1078 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Behavioral / heuristic.
- **Detection rationale:** Require app seen in days 8–14, absent in days 1–7 (excluding latest 3h), now making successful requests.
- **Tuning / false positives / coverage:** Monthly/seasonal jobs may be normal; extend retention outside scheduled rule for longer baselines.
- **Analyst investigation:** Inspect inventory and last approved use; review permissions and accessed endpoints.
- **Files:** [ARM JSON](templates/MG19.json) · [Detection KQL](queries/MG19.kql) · [Native authentication correlation KQL](correlations/MG19.kql).

<a id="mg20"></a>
#### MG20 — New high-impact permission claims for application

- **Severity / schedule:** High | frequency `PT30M` | query period `P14D` | disabled by default.
- **ATT&CK:** PrivilegeEscalation; T1098 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Behavioral / heuristic.
- **Detection rationale:** Split token roles and scopes, compare individual high-impact claims with historical app claims, require app history.
- **Tuning / false positives / coverage:** Check role/scope serialization in your tenant; grant visibility may differ from token claims.
- **Analyst investigation:** Compare permission grant audits and confirm actual permission use; claim presence alone does not prove endpoint required it.
- **Files:** [ARM JSON](templates/MG20.json) · [Detection KQL](queries/MG20.kql) · [Native authentication correlation KQL](correlations/MG20.kql).

<a id="mg21"></a>
#### MG21 — Risky service principal accessing protected data

- **Severity / schedule:** High | frequency `PT30M` | query period `P14D` | disabled by default.
- **ATT&CK:** Collection; T1078 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AADRiskyServicePrincipals](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadriskyserviceprincipals).
- **Evidence and correlation confidence:** SP identity match.
- **Detection rationale:** Match latest Entra workload risk state by service principal object ID and successful sensitive API access.
- **Tuning / false positives / coverage:** Risk snapshots and licensing must be available; prioritize confirmed compromise.
- **Analyst investigation:** Review workload risk detection, credentials, owners and access scope.
- **Files:** [ARM JSON](templates/MG21.json) · [Detection KQL](queries/MG21.kql) · [Native authentication correlation KQL](correlations/MG21.kql).

<a id="mg22"></a>
#### MG22 — Unfamiliar app accesses priority mailbox

- **Severity / schedule:** High | frequency `PT30M` | query period `P14D` | disabled by default.
- **ATT&CK:** Collection; T1114 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), `Watchlist:MGPriorityIdentities`.
- **Evidence and correlation confidence:** Watchlist identity/novelty heuristic.
- **Detection rationale:** Match target mailbox GUID/UPN to the priority identity watchlist; detect app that had not accessed that target in prior 14 days.
- **Tuning / false positives / coverage:** Seed both object ID and normalized UPN aliases for each mailbox; this misses aliases and opaque targets. Exempt approved new integrations.
- **Analyst investigation:** Verify target identity, app consent and MailItemsAccessed records.
- **Files:** [ARM JSON](templates/MG22.json) · [Detection KQL](queries/MG22.kql) · [Native authentication correlation KQL](correlations/MG22.kql).

<a id="mg23"></a>
#### MG23 — Application-only API call volume spike

- **Severity / schedule:** Medium | frequency `PT30M` | query period `P14D` | disabled by default.
- **ATT&CK:** Collection; T1213 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Behavioral / heuristic.
- **Detection rationale:** Compare current three-hour appetite of app-context requests against prior active three-hour buckets; exclude delegated context.
- **Tuning / false positives / coverage:** Compare same business hours, workload and scheduled jobs; absence of UserId is a context heuristic.
- **Analyst investigation:** Use service principal sign-in logs and roles to validate identity type, then inspect endpoints.
- **Files:** [ARM JSON](templates/MG23.json) · [Detection KQL](queries/MG23.kql) · [Native authentication correlation KQL](correlations/MG23.kql).

<a id="mg24"></a>
#### MG24 — Managed identity accesses a new Graph resource family

- **Severity / schedule:** High | frequency `PT30M` | query period `P14D` | disabled by default.
- **ATT&CK:** Discovery; T1078 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AADManagedIdentitySignInLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadmanagedidentitysigninlogs).
- **Evidence and correlation confidence:** Exact token plus novelty.
- **Detection rationale:** Match managed identity token issuance, then detect new API root family compared with prior history for the same service principal.
- **Tuning / false positives / coverage:** Exclude newly approved workloads; resource family is coarse and does not distinguish subresource.
- **Analyst investigation:** Inspect managed identity origin and workload assignment.
- **Files:** [ARM JSON](templates/MG24.json) · [Detection KQL](queries/MG24.kql) · [Native authentication correlation KQL](correlations/MG24.kql).

<a id="mg25"></a>
#### MG25 — Publisher-risk application accesses sensitive resources

- **Severity / schedule:** High | frequency `PT30M` | query period `PT3H` | disabled by default.
- **ATT&CK:** Collection; T1213 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), `Watchlist:MGPublisherRiskApps`.
- **Evidence and correlation confidence:** Tenant-maintained app inventory + app ID match; validate publisher.
- **Detection rationale:** Correlate sensitive Graph API access with an explicitly maintained inventory of unverified or otherwise risky publisher app IDs. Unknown inventory is not the same as unverified publisher.
- **Tuning / false positives / coverage:** Populate from reviewed Entra or Defender App governance inventory and refresh it. Missing app inventory does not establish risk. For direct OAuthAppInfo hunting see the Defender appendix.
- **Analyst investigation:** Verify publisher in Entra, consent and actual resource access.
- **Files:** [ARM JSON](templates/MG25.json) · [Detection KQL](queries/MG25.kql) · [Native authentication correlation KQL](correlations/MG25.kql).

<a id="mg26"></a>
#### MG26 — Authentication method change for an established app

- **Severity / schedule:** High | frequency `PT30M` | query period `P14D` | disabled by default.
- **ATT&CK:** CredentialAccess; T1078 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Behavioral / heuristic.
- **Detection rationale:** Compare current Graph ClientAuthMethod against historical observed methods for the same app/service principal; enrich investigation with exact sign-in token.
- **Tuning / false positives / coverage:** 0/public, 1/secret, 2/certificate per schema; verify nulls and sanctioned changes.
- **Analyst investigation:** Compare credential key and recent rotation events in sign-in/audit logs.
- **Files:** [ARM JSON](templates/MG26.json) · [Detection KQL](queries/MG26.kql) · [Native authentication correlation KQL](correlations/MG26.kql).

### Reconnaissance

[MG27](#mg27) · [MG28](#mg28) · [MG29](#mg29) · [MG30](#mg30) · [MG31](#mg31) · [MG32](#mg32) · [MG33](#mg33) · [MG34](#mg34) · [MG35](#mg35) · [MG36](#mg36) · [MG37](#mg37) · [MG38](#mg38)

<a id="mg27"></a>
#### MG27 — Mass user enumeration

- **Severity / schedule:** Medium | frequency `PT30M` | query period `PT3H` | disabled by default.
- **ATT&CK:** Discovery; T1087 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Behavioral / heuristic.
- **Detection rationale:** Count distinct request IDs for successful GET operations in the specified resource family within 30 minutes; threshold 80.
- **Tuning / false positives / coverage:** Users/identity inventory and sync tools may query frequently.
- **Analyst investigation:** Review endpoint diversity, query parameters, caller permission and authentication context.
- **Files:** [ARM JSON](templates/MG27.json) · [Detection KQL](queries/MG27.kql) · [Native authentication correlation KQL](correlations/MG27.kql).

<a id="mg28"></a>
#### MG28 — Mass group enumeration

- **Severity / schedule:** Medium | frequency `PT30M` | query period `PT3H` | disabled by default.
- **ATT&CK:** Discovery; T1069 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Behavioral / heuristic.
- **Detection rationale:** Count distinct request IDs for successful GET operations in the specified resource family within 30 minutes; threshold 60.
- **Tuning / false positives / coverage:** Group provisioning and membership sync often generate this pattern.
- **Analyst investigation:** Review group types, privileged group targets and sign-in context.
- **Files:** [ARM JSON](templates/MG28.json) · [Detection KQL](queries/MG28.kql) · [Native authentication correlation KQL](correlations/MG28.kql).

<a id="mg29"></a>
#### MG29 — Directory role enumeration

- **Severity / schedule:** Medium | frequency `PT30M` | query period `PT3H` | disabled by default.
- **ATT&CK:** Discovery; T1069 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Behavioral / heuristic.
- **Detection rationale:** Count distinct request IDs for successful GET operations in the specified resource family within 30 minutes; threshold 30.
- **Tuning / false positives / coverage:** Privileged access reviews and governance jobs may be normal.
- **Analyst investigation:** Check role discovery by new or unexpected app; investigate subsequent privileged changes.
- **Files:** [ARM JSON](templates/MG29.json) · [Detection KQL](queries/MG29.kql) · [Native authentication correlation KQL](correlations/MG29.kql).

<a id="mg30"></a>
#### MG30 — Application registration discovery

- **Severity / schedule:** Medium | frequency `PT30M` | query period `PT3H` | disabled by default.
- **ATT&CK:** Discovery; T1526 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Behavioral / heuristic.
- **Detection rationale:** Count distinct request IDs for successful GET operations in the specified resource family within 30 minutes; threshold 50.
- **Tuning / false positives / coverage:** Application inventory and registration review tools may be expected.
- **Analyst investigation:** Review app ownership and whether credential or permission changes follow.
- **Files:** [ARM JSON](templates/MG30.json) · [Detection KQL](queries/MG30.kql) · [Native authentication correlation KQL](correlations/MG30.kql).

<a id="mg31"></a>
#### MG31 — Service principal discovery

- **Severity / schedule:** Medium | frequency `PT30M` | query period `PT3H` | disabled by default.
- **ATT&CK:** Discovery; T1526 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Behavioral / heuristic.
- **Detection rationale:** Count distinct request IDs for successful GET operations in the specified resource family within 30 minutes; threshold 50.
- **Tuning / false positives / coverage:** Inventory and Cloud Security Posture Management can be noisy.
- **Analyst investigation:** Identify target service principals and subsequent credential changes.
- **Files:** [ARM JSON](templates/MG31.json) · [Detection KQL](queries/MG31.kql) · [Native authentication correlation KQL](correlations/MG31.kql).

<a id="mg32"></a>
#### MG32 — OAuth grant enumeration

- **Severity / schedule:** Medium | frequency `PT30M` | query period `PT3H` | disabled by default.
- **ATT&CK:** Discovery; T1526 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Behavioral / heuristic.
- **Detection rationale:** Count distinct request IDs for successful GET operations in the specified resource family within 30 minutes; threshold 25.
- **Tuning / false positives / coverage:** Consent review automation may enumerate grants.
- **Analyst investigation:** Review app identity and whether new grant operations follow.
- **Files:** [ARM JSON](templates/MG32.json) · [Detection KQL](queries/MG32.kql) · [Native authentication correlation KQL](correlations/MG32.kql).

<a id="mg33"></a>
#### MG33 — Application role assignment enumeration

- **Severity / schedule:** Medium | frequency `PT30M` | query period `PT3H` | disabled by default.
- **ATT&CK:** Discovery; T1069 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Behavioral / heuristic.
- **Detection rationale:** Count distinct request IDs for successful GET operations in the specified resource family within 30 minutes; threshold 25.
- **Tuning / false positives / coverage:** Access reviews and permission inventory jobs may legitimately enumerate role bindings.
- **Analyst investigation:** Inspect targeted client/resource identities and actor permissions.
- **Files:** [ARM JSON](templates/MG33.json) · [Detection KQL](queries/MG33.kql) · [Native authentication correlation KQL](correlations/MG33.kql).

<a id="mg34"></a>
#### MG34 — Conditional Access policy discovery

- **Severity / schedule:** Medium | frequency `PT30M` | query period `PT3H` | disabled by default.
- **ATT&CK:** Discovery; T1087 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Behavioral / heuristic.
- **Detection rationale:** Count distinct request IDs for successful GET operations in the specified resource family within 30 minutes; threshold 20.
- **Tuning / false positives / coverage:** Security posture scanners and admins may inspect policies.
- **Analyst investigation:** Determine whether policy reads precede changes or risky access.
- **Files:** [ARM JSON](templates/MG34.json) · [Detection KQL](queries/MG34.kql) · [Native authentication correlation KQL](correlations/MG34.kql).

<a id="mg35"></a>
#### MG35 — Managed or directory device enumeration

- **Severity / schedule:** Medium | frequency `PT30M` | query period `PT3H` | disabled by default.
- **ATT&CK:** Discovery; T1018 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Behavioral / heuristic.
- **Detection rationale:** Count distinct request IDs for successful GET operations in the specified resource family within 30 minutes; threshold 70.
- **Tuning / false positives / coverage:** Device inventory or Intune management tools may be noisy.
- **Analyst investigation:** Verify caller and compare managed device/device inventory.
- **Files:** [ARM JSON](templates/MG35.json) · [Detection KQL](queries/MG35.kql) · [Native authentication correlation KQL](correlations/MG35.kql).

<a id="mg36"></a>
#### MG36 — Authentication method discovery across users

- **Severity / schedule:** High | frequency `PT30M` | query period `PT3H` | disabled by default.
- **ATT&CK:** Discovery; T1087 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Behavioral / heuristic.
- **Detection rationale:** Count distinct target user identifiers for successful GET operations in the specified resource family within 30 minutes; threshold 10.
- **Tuning / false positives / coverage:** Helpdesk and authentication method reporting may be authorized.
- **Analyst investigation:** Review distinct target users, privileged accounts and subsequent MFA changes.
- **Files:** [ARM JSON](templates/MG36.json) · [Detection KQL](queries/MG36.kql) · [Native authentication correlation KQL](correlations/MG36.kql).

<a id="mg37"></a>
#### MG37 — Security incident or alert discovery

- **Severity / schedule:** High | frequency `PT30M` | query period `P14D` | disabled by default.
- **ATT&CK:** Discovery; T1518 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Resource family and historical novelty.
- **Detection rationale:** Detect at least 20 alert/incident enumeration calls in 30 minutes by an actor/app pair not previously observed reading security APIs during the 14-day baseline.
- **Tuning / false positives / coverage:** SIEM/SOAR and security tools often read these endpoints.
- **Analyst investigation:** Check authorized security app inventory, actor and subsequent incident updates.
- **Files:** [ARM JSON](templates/MG37.json) · [Detection KQL](queries/MG37.kql) · [Native authentication correlation KQL](correlations/MG37.kql).

<a id="mg38"></a>
#### MG38 — Multiple directory resource families enumerated

- **Severity / schedule:** High | frequency `PT30M` | query period `PT3H` | disabled by default.
- **ATT&CK:** Discovery; T1087, T1069, T1526 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Behavioral / heuristic.
- **Detection rationale:** Detect five or more directory resource families read by the same app/actor in 30 minutes with at least 50 requests.
- **Tuning / false positives / coverage:** Authorized tenant inventory and compliance tools may touch all directory families.
- **Analyst investigation:** Inspect client, token context and whether privileged writes follow.
- **Files:** [ARM JSON](templates/MG38.json) · [Detection KQL](queries/MG38.kql) · [Native authentication correlation KQL](correlations/MG38.kql).

### Privilege escalation and persistence

[MG39](#mg39) · [MG40](#mg40) · [MG41](#mg41) · [MG42](#mg42) · [MG43](#mg43) · [MG44](#mg44) · [MG45](#mg45) · [MG46](#mg46) · [MG47](#mg47) · [MG48](#mg48) · [MG49](#mg49) · [MG50](#mg50)

<a id="mg39"></a>
#### MG39 — Privileged directory role assignment

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** PrivilegeEscalation; T1098 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs).
- **Evidence and correlation confidence:** Actor or target identity/time; verify request and audit object.
- **Detection rationale:** Directory role change by a Graph actor, audit action within 30 minutes.
- **Tuning / false positives / coverage:** Validate exact role ID and target principal; exclude approved PIM assignments.
- **Analyst investigation:** Inspect target role, actor privilege, PIM request and access after assignment.
- **Files:** [ARM JSON](templates/MG39.json) · [Detection KQL](queries/MG39.kql) · [Native authentication correlation KQL](correlations/MG39.kql).

<a id="mg40"></a>
#### MG40 — Privileged role-assignable group membership change

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** PrivilegeEscalation; T1098 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs), `Watchlist:MGPrivilegedGroups`.
- **Evidence and correlation confidence:** Actor, group target and time.
- **Detection rationale:** Correlate Graph group membership writes with a successful membership audit event for a configured privileged group.
- **Tuning / false positives / coverage:** Maintain role-assignable group object IDs; ensure audit target group is recorded.
- **Analyst investigation:** Verify group role assignments, membership delta and change authorization.
- **Files:** [ARM JSON](templates/MG40.json) · [Detection KQL](queries/MG40.kql) · [Native authentication correlation KQL](correlations/MG40.kql).

<a id="mg41"></a>
#### MG41 — Unexpected PIM eligibility or activation

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** PrivilegeEscalation; T1098 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs).
- **Evidence and correlation confidence:** Actor or target identity/time; verify request and audit object.
- **Detection rationale:** Identify PIM role request and audit eligibility or activation operation by actor.
- **Tuning / false positives / coverage:** Approved PIM workflows and emergency access are expected.
- **Analyst investigation:** Check approval, justification, role scope and subsequent API activity.
- **Files:** [ARM JSON](templates/MG41.json) · [Detection KQL](queries/MG41.kql) · [Native authentication correlation KQL](correlations/MG41.kql).

<a id="mg42"></a>
#### MG42 — High-impact app permission grant

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** PrivilegeEscalation; T1098 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs).
- **Evidence and correlation confidence:** Actor/time plus parsed permission value; validate exact grant target.
- **Detection rationale:** Detect a Graph grant mutation plus successful audit by the same actor containing an explicit high-impact permission value. No unconditional role-assignment branch.
- **Tuning / false positives / coverage:** The maintained permission list is illustrative, not exhaustive. Grant records without resolvable names/client target are not captured; resolve IDs and audit directly.
- **Analyst investigation:** Confirm permission scope and target service principal; inspect subsequent use.
- **Files:** [ARM JSON](templates/MG42.json) · [Detection KQL](queries/MG42.kql) · [Native authentication correlation KQL](correlations/MG42.kql).

<a id="mg43"></a>
#### MG43 — Unexpected user account creation

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Persistence; T1136 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs).
- **Evidence and correlation confidence:** Actor or target identity/time; verify request and audit object.
- **Detection rationale:** Confirm a Graph user creation request with a nearby audit event by the same actor.
- **Tuning / false positives / coverage:** Allow approved identity lifecycle/provisioning jobs (with ticket and owner).
- **Analyst investigation:** Verify new user, source IP, license, role and sign-in history.
- **Files:** [ARM JSON](templates/MG43.json) · [Detection KQL](queries/MG43.kql) · [Native authentication correlation KQL](correlations/MG43.kql).

<a id="mg44"></a>
#### MG44 — Guest invitation followed by sensitive resource access

- **Severity / schedule:** High | frequency `PT30M` | query period `P2D` | disabled by default.
- **ATT&CK:** InitialAccess; T1078 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs).
- **Evidence and correlation confidence:** Actor or target identity/time; verify request and audit object.
- **Detection rationale:** Correlate guest invitation target to subsequent successful sensitive access by that user in 24 hours.
- **Tuning / false positives / coverage:** Guest invitations and collaboration are expected; use guest target and resource sensitivity.
- **Analyst investigation:** Verify inviter, external tenant, guest membership and consent.
- **Files:** [ARM JSON](templates/MG44.json) · [Detection KQL](queries/MG44.kql) · [Native authentication correlation KQL](correlations/MG44.kql).

<a id="mg45"></a>
#### MG45 — Unexpected user password or credential reset

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Persistence; T1098 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs).
- **Evidence and correlation confidence:** Actor or target identity/time; verify request and audit object.
- **Detection rationale:** Detect Graph user write/reset with a nearby password audit operation by the same actor. Require the Graph target to match the audit user ID or UPN. For /me use the delegated user ID.
- **Tuning / false positives / coverage:** Self-service password reset and helpdesk activities may be routine. A missing target or an unresolvable UPN prevents a match.
- **Analyst investigation:** Confirm target account, requestor ticket and subsequent sign-in.
- **Files:** [ARM JSON](templates/MG45.json) · [Detection KQL](queries/MG45.kql) · [Native authentication correlation KQL](correlations/MG45.kql).

<a id="mg46"></a>
#### MG46 — MFA method registration for priority identity

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Persistence; T1098 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs), `Watchlist:MGPriorityIdentities`.
- **Evidence and correlation confidence:** Actor or target identity/time; verify request and audit object.
- **Detection rationale:** Correlate authentication-method write by actor with audit target on priority identity watchlist. Require the Graph target to match the audit user ID or UPN. For /me use the delegated user ID.
- **Tuning / false positives / coverage:** Seed priority identity IDs; distinguish normal enrollment and admin-assisted registration. A missing target or an unresolvable UPN prevents a match.
- **Analyst investigation:** Validate registered method, actor, target and approval.
- **Files:** [ARM JSON](templates/MG46.json) · [Detection KQL](queries/MG46.kql) · [Native authentication correlation KQL](correlations/MG46.kql).

<a id="mg47"></a>
#### MG47 — Authentication method removed or replaced

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Persistence; T1556 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs).
- **Evidence and correlation confidence:** Actor or target identity/time; verify request and audit object.
- **Detection rationale:** Correlate Graph authentication-method changes with a nearby successful audit event by actor. Require the Graph target to match the audit user ID or UPN. For /me use the delegated user ID.
- **Tuning / false positives / coverage:** Legitimate method migrations and helpdesk interventions may be common. A missing target or an unresolvable UPN prevents a match.
- **Analyst investigation:** Inspect old/new authentication method and confirm change was expected.
- **Files:** [ARM JSON](templates/MG47.json) · [Detection KQL](queries/MG47.kql) · [Native authentication correlation KQL](correlations/MG47.kql).

<a id="mg48"></a>
#### MG48 — Re-enabled user performs Graph access

- **Severity / schedule:** High | frequency `PT30M` | query period `P2D` | disabled by default.
- **ATT&CK:** Persistence; T1098 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs).
- **Evidence and correlation confidence:** User target, latest state, token issuance/time.
- **Detection rationale:** Detect access with a newly issued token after latest recorded re-enable event, rather than matching an old token or a superseded account state.
- **Tuning / false positives / coverage:** Check modifiedProperties old/new Boolean; automated reactivations are expected.
- **Analyst investigation:** Confirm identity lifecycle ticket, disablement reason and new authentication.
- **Files:** [ARM JSON](templates/MG48.json) · [Detection KQL](queries/MG48.kql) · [Native authentication correlation KQL](correlations/MG48.kql).

<a id="mg49"></a>
#### MG49 — Federated identity credential changed

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Persistence; T1098 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs).
- **Evidence and correlation confidence:** Actor or target identity/time; verify request and audit object.
- **Detection rationale:** Detect Graph federated credential write with adjacent directory audit actor change.
- **Tuning / false positives / coverage:** Approved workload federation onboarding, deployment and rotation may be normal.
- **Analyst investigation:** Inspect target app, issuer/subject/audience and authorized pipeline.
- **Files:** [ARM JSON](templates/MG49.json) · [Detection KQL](queries/MG49.kql) · [Native authentication correlation KQL](correlations/MG49.kql).

<a id="mg50"></a>
#### MG50 — Application redirect or federation settings changed

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Persistence; T1556 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs).
- **Evidence and correlation confidence:** Actor or target identity/time; verify request and audit object.
- **Detection rationale:** Graph write correlated with audit property names for redirect URIs or federation settings.
- **Tuning / false positives / coverage:** Require actual changed values; expected app registration updates may be frequent.
- **Analyst investigation:** Inspect old/new redirect locations or federation settings and verify ownership.
- **Files:** [ARM JSON](templates/MG50.json) · [Detection KQL](queries/MG50.kql) · [Native authentication correlation KQL](correlations/MG50.kql).

### Exchange Online

[MG51](#mg51) · [MG52](#mg52) · [MG53](#mg53) · [MG54](#mg54) · [MG55](#mg55) · [MG56](#mg56) · [MG57](#mg57) · [MG58](#mg58) · [MG59](#mg59) · [MG60](#mg60) · [MG61](#mg61) · [MG62](#mg62)

<a id="mg51"></a>
#### MG51 — Mass mailbox reading

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Collection; T1114 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [OfficeActivity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity).
- **Evidence and correlation confidence:** Graph request signal; exact token workload enrichment when present.
- **Detection rationale:** Detect 100 successful Exchange mailbox Graph read requests by actor/app per hour; optionally enrich with mail audit.
- **Tuning / false positives / coverage:** Email clients and archive integrations can create high volumes; tune by app and mailbox.
- **Analyst investigation:** Confirm audit owner, access type, and count of distinct message items where logged.
- **Files:** [ARM JSON](templates/MG51.json) · [Detection KQL](queries/MG51.kql) · [Native authentication correlation KQL](correlations/MG51.kql).

<a id="mg52"></a>
#### MG52 — One app accesses multiple mailboxes

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Collection; T1114 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [OfficeActivity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity).
- **Evidence and correlation confidence:** Graph request signal; exact token workload enrichment when present.
- **Detection rationale:** Detect a caller/app reading at least ten distinct mailbox path identities in an hour; object-ID/UPN aliasing can overcount. Exact token workload evidence is optional.
- **Tuning / false positives / coverage:** Backup, compliance and mail security apps legitimately access many mailboxes.
- **Analyst investigation:** Identify all affected mailbox owners, app grant and business purpose.
- **Files:** [ARM JSON](templates/MG52.json) · [Detection KQL](queries/MG52.kql) · [Native authentication correlation KQL](correlations/MG52.kql).

<a id="mg53"></a>
#### MG53 — Unusual mailbox search activity

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Collection; T1114 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [OfficeActivity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity).
- **Evidence and correlation confidence:** Graph request signal; exact token workload enrichment when present.
- **Detection rationale:** Detect 30+ Graph mailbox query/search/filter requests by caller/app within an hour, optionally enrich with Exchange audit.
- **Tuning / false positives / coverage:** Search filters are normal; distinguish new app and sensitive target.
- **Analyst investigation:** Inspect query metadata safely, determine owner and review search audit coverage.
- **Files:** [ARM JSON](templates/MG53.json) · [Detection KQL](queries/MG53.kql) · [Native authentication correlation KQL](correlations/MG53.kql).

<a id="mg54"></a>
#### MG54 — High-volume mailbox attachment retrieval

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Collection; T1114 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [OfficeActivity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity).
- **Evidence and correlation confidence:** Graph request signal; exact token workload enrichment when present.
- **Detection rationale:** Detect 50+ Graph mail attachment retrieval or enumeration requests by actor/app in an hour, optionally enrich with attachment audit.
- **Tuning / false positives / coverage:** Archive, antivirus and backup workflows can retrieve many attachments.
- **Analyst investigation:** Review mailbox and affected items; confirm data sensitivity.
- **Files:** [ARM JSON](templates/MG54.json) · [Detection KQL](queries/MG54.kql) · [Native authentication correlation KQL](correlations/MG54.kql).

<a id="mg55"></a>
#### MG55 — Unexpected inbox rule creation or modification

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Collection; T1114 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [OfficeActivity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity).
- **Evidence and correlation confidence:** Graph request signal; exact token workload enrichment when present.
- **Detection rationale:** Detect successful Graph inbox-rule creation or modification. The audit record is optional evidence; URI alone cannot reveal forwarding or deletion action.
- **Tuning / false positives / coverage:** Rule synchronization and user mail organization are normal; check forwarding or deletion actions.
- **Analyst investigation:** Inspect workload parameters and exact new rule actions; verify user intent.
- **Files:** [ARM JSON](templates/MG55.json) · [Detection KQL](queries/MG55.kql) · [Native authentication correlation KQL](correlations/MG55.kql).

<a id="mg56"></a>
#### MG56 — Mailbox forwarding behavior

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Collection; T1114 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [OfficeActivity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity).
- **Evidence and correlation confidence:** Exact token; related workload operation, not per-request proof.
- **Detection rationale:** Correlate successful Graph API activity in the matching mailbox resource path with a relevant Exchange audit operation via shared token and a 60-minute window.
- **Tuning / false positives / coverage:** Require forwarding-related audit properties; forwarding alone may be authorized.
- **Analyst investigation:** Inspect recipient domain, rule/forward destination and message trace.
- **Files:** [ARM JSON](templates/MG56.json) · [Detection KQL](queries/MG56.kql) · [Native authentication correlation KQL](correlations/MG56.kql).

<a id="mg57"></a>
#### MG57 — Mass email sending with outgoing email evidence

- **Severity / schedule:** High | frequency `PT30M` | query period `P14D` | disabled by default.
- **ATT&CK:** InitialAccess; T1566 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [IdentityInfo](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/identityinfo), [EmailEvents](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/emailevents).
- **Evidence and correlation confidence:** User email and time; not per-message linkage.
- **Detection rationale:** Find 30+ successful send/reply/forward Graph requests in one hour by a delegated user and correlate outbound mail telemetry using normalized sender address.
- **Tuning / false positives / coverage:** Shared mailboxes and app-only senders require target mapping; aliases, BCC and multiple recipients differ from API call counts.
- **Analyst investigation:** Review email direction, recipients, delivery and suspicious subjects; confirm sending app.
- **Files:** [ARM JSON](templates/MG57.json) · [Detection KQL](queries/MG57.kql) · [Native authentication correlation KQL](correlations/MG57.kql).

<a id="mg58"></a>
#### MG58 — Suspicious OAuth consent followed by sending email

- **Severity / schedule:** High | frequency `PT30M` | query period `P2D` | disabled by default.
- **ATT&CK:** Persistence, InitialAccess; T1098, T1566 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs), [OfficeActivity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity).
- **Evidence and correlation confidence:** Client SP/time + optional token workload context.
- **Detection rationale:** Match email-sending Graph requests by client SP to recent consent; enrich with related token-linked Send audit when available, but do not suppress the Graph signal when workload audit is missing.
- **Tuning / false positives / coverage:** Approved mail applications can send after consent; validate client SP, actual delivery and recipient via Exchange audit/message trace.
- **Analyst investigation:** Validate consent, app publisher, mailbox sender, recipients and email trace.
- **Files:** [ARM JSON](templates/MG58.json) · [Detection KQL](queries/MG58.kql) · [Native authentication correlation KQL](correlations/MG58.kql).

<a id="mg59"></a>
#### MG59 — Mass message deletion or movement

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Impact; T1070 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [OfficeActivity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity).
- **Evidence and correlation confidence:** Graph request signal; exact token workload enrichment when present.
- **Detection rationale:** Detect 50+ successful Exchange message move/delete requests by actor/app in one hour; optional workload evidence corroborates actual actions.
- **Tuning / false positives / coverage:** Mailbox cleanup, retention and migrations may be expected.
- **Analyst investigation:** Inspect affected items, folder destinations and legitimate retention policy.
- **Files:** [ARM JSON](templates/MG59.json) · [Detection KQL](queries/MG59.kql) · [Native authentication correlation KQL](correlations/MG59.kql).

<a id="mg60"></a>
#### MG60 — Mailbox settings changed unexpectedly

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Collection; T1114 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [OfficeActivity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity).
- **Evidence and correlation confidence:** Graph request signal; exact token workload enrichment when present.
- **Detection rationale:** Detect successful Graph mailbox-settings change with optional Exchange audit; review the setting actually modified.
- **Tuning / false positives / coverage:** Mailbox settings changes are not inherently suspicious; confirm actual operation and account.
- **Analyst investigation:** Review old and new settings and change history.
- **Files:** [ARM JSON](templates/MG60.json) · [Detection KQL](queries/MG60.kql) · [Native authentication correlation KQL](correlations/MG60.kql).

<a id="mg61"></a>
#### MG61 — Priority mailbox access with native workload evidence

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Collection; T1114 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [OfficeActivity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity), `Watchlist:MGPriorityIdentities`.
- **Evidence and correlation confidence:** Exact token plus mailbox audit identity.
- **Detection rationale:** Match a successful Graph mail read to Exchange audit using exact token; identify priority mailbox via owner UPN watchlist.
- **Tuning / false positives / coverage:** Add priority mailbox UPNs, not only user GUIDs; approve necessary mail clients.
- **Analyst investigation:** Verify mailbox owner, accessed operations, app grant and actor identity.
- **Files:** [ARM JSON](templates/MG61.json) · [Detection KQL](queries/MG61.kql) · [Native authentication correlation KQL](correlations/MG61.kql).

<a id="mg62"></a>
#### MG62 — Contact or calendar data collection

- **Severity / schedule:** Medium | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Collection; T1114 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [OfficeActivity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity).
- **Evidence and correlation confidence:** Graph request signal; exact token workload enrichment when present.
- **Detection rationale:** Detect high-volume Exchange calendar/contact API requests by actor/app in an hour. Office audit is optional context and may not log equivalent read operations.
- **Tuning / false positives / coverage:** Calendar sync produces high request volumes. Audit events may not capture direct contact/calendar reads.
- **Analyst investigation:** Verify target users, app purpose, scope and record availability.
- **Files:** [ARM JSON](templates/MG62.json) · [Detection KQL](queries/MG62.kql) · [Native authentication correlation KQL](correlations/MG62.kql).

### SharePoint, OneDrive and Teams

[MG63](#mg63) · [MG64](#mg64) · [MG65](#mg65) · [MG66](#mg66) · [MG67](#mg67) · [MG68](#mg68) · [MG69](#mg69) · [MG70](#mg70) · [MG71](#mg71) · [MG72](#mg72)

<a id="mg63"></a>
#### MG63 — Mass SharePoint or OneDrive content retrieval

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Collection; T1530 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [OfficeActivity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity).
- **Evidence and correlation confidence:** Graph request signal; exact token workload enrichment when present.
- **Detection rationale:** Count 100 site or drive reads per actor and app in one hour. Include HTTP 302 only on recognized driveItem content routes. A redirect records a request and cannot prove download completion. Check file audit for access evidence.
- **Tuning / false positives / coverage:** Sync, indexing and backup tools may be high volume.
- **Analyst investigation:** Validate actual file access/download records, app identity and data owner.
- **Files:** [ARM JSON](templates/MG63.json) · [Detection KQL](queries/MG63.kql) · [Native authentication correlation KQL](correlations/MG63.kql).

<a id="mg64"></a>
#### MG64 — High file API response volume

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Collection; T1530 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [OfficeActivity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity).
- **Evidence and correlation confidence:** Graph request signal; exact token workload enrichment when present.
- **Detection rationale:** Detect at least 50 MiB of successful Graph response data from drive/site APIs within one hour. Response bytes are not proof of actual downloads; file audit adds optional corroboration.
- **Tuning / false positives / coverage:** API response volume is not exact downloaded content; baseline by app and workload.
- **Analyst investigation:** Check downloaded files, distinct objects and expected business operation.
- **Files:** [ARM JSON](templates/MG64.json) · [Detection KQL](queries/MG64.kql) · [Native authentication correlation KQL](correlations/MG64.kql).

<a id="mg65"></a>
#### MG65 — Unfamiliar app accesses sensitivity-labelled files

- **Severity / schedule:** High | frequency `PT30M` | query period `P14D` | disabled by default.
- **ATT&CK:** Collection; T1530 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [OfficeActivity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity).
- **Evidence and correlation confidence:** Exact token; workload association, not exact file/transaction.
- **Detection rationale:** Match successful file API read to token-linked workload audit with a sensitivity label; require app/actor pair absent from file-read history in prior 14 days. Include HTTP 302 on driveItem content routes. A redirect alone cannot establish transfer. Verify the file and time with the token-linked audit evidence.
- **Tuning / false positives / coverage:** Any nonempty label is broad; filter high-sensitivity label IDs. New integrations and stale baselines can trigger. Validate app and identity ownership.
- **Analyst investigation:** Validate label, file owner and app business purpose.
- **Files:** [ARM JSON](templates/MG65.json) · [Detection KQL](queries/MG65.kql) · [Native authentication correlation KQL](correlations/MG65.kql).

<a id="mg66"></a>
#### MG66 — External sharing permission changes

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Impact; T1565 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [OfficeActivity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity).
- **Evidence and correlation confidence:** Exact token; workload association, not exact file/transaction.
- **Detection rationale:** Match successful Graph file permission/link mutation by exact token to a sharing audit record explicitly identifying a Guest or Partner target; does not assume every sharing operation is external.
- **Tuning / false positives / coverage:** External target type may be missing on some sharing records. Review actual recipient, organization and permission; approved guest collaboration is normal.
- **Analyst investigation:** Identify recipient, sharing type, link permissions and data sensitivity.
- **Files:** [ARM JSON](templates/MG66.json) · [Detection KQL](queries/MG66.kql) · [Native authentication correlation KQL](correlations/MG66.kql).

<a id="mg67"></a>
#### MG67 — Anonymous sharing link created

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Impact; T1565 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [OfficeActivity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity).
- **Evidence and correlation confidence:** Exact token; workload association, not exact file/transaction.
- **Detection rationale:** Match the successful Graph resource request to relevant Microsoft 365 audit operations by exact token and time.
- **Tuning / false positives / coverage:** Organization-level link controls and approved external collaboration can explain this.
- **Analyst investigation:** Verify link scope, item, requester and whether it was subsequently used.
- **Files:** [ARM JSON](templates/MG67.json) · [Detection KQL](queries/MG67.kql) · [Native authentication correlation KQL](correlations/MG67.kql).

<a id="mg68"></a>
#### MG68 — Mass file deletion or modification

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Impact; T1565 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [OfficeActivity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity).
- **Evidence and correlation confidence:** Graph request signal; exact token workload enrichment when present.
- **Detection rationale:** Detect 50+ candidate file/item mutation requests in an hour, with optional audit. Review verb, path, actual delta and distinction from list item operations.
- **Tuning / false positives / coverage:** Migration and sync jobs can modify large numbers of files.
- **Analyst investigation:** Confirm audit result, impacted site/object and restoration availability.
- **Files:** [ARM JSON](templates/MG68.json) · [Detection KQL](queries/MG68.kql) · [Native authentication correlation KQL](correlations/MG68.kql).

<a id="mg69"></a>
#### MG69 — Cross-site collection

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Collection; T1530 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [OfficeActivity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity).
- **Evidence and correlation confidence:** Exact token; workload association, not exact file/transaction.
- **Detection rationale:** Match the successful Graph resource request to relevant Microsoft 365 audit operations by exact token and time. Require 10 SiteCount in one hour. Include HTTP 302 on driveItem content routes. A redirect alone cannot establish transfer. Verify the file and time with the token-linked audit evidence.
- **Tuning / false positives / coverage:** DLP, search, compliance and backup integrations may span many sites.
- **Analyst investigation:** Inspect site set, labels and app authorization; audit token is broader than one request.
- **Files:** [ARM JSON](templates/MG69.json) · [Detection KQL](queries/MG69.kql) · [Native authentication correlation KQL](correlations/MG69.kql).

<a id="mg70"></a>
#### MG70 — Teams chat or channel message collection

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Collection; T1213 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [OfficeActivity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity).
- **Evidence and correlation confidence:** Graph request signal; exact token workload enrichment when present.
- **Detection rationale:** Detect 50+ Teams message reads, including channel and chat getAllMessages requests, per actor/app in an hour; attach token-related Teams audit where recorded.
- **Tuning / false positives / coverage:** Teams audit operation coverage varies; verify event names in your tenant. API reads are primary evidence.
- **Analyst investigation:** Review target chat/channel IDs and the associated Teams audit if available.
- **Files:** [ARM JSON](templates/MG70.json) · [Detection KQL](queries/MG70.kql) · [Native authentication correlation KQL](correlations/MG70.kql).

<a id="mg71"></a>
#### MG71 — Mass Teams message posting

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Persistence; T1098 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [OfficeActivity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity).
- **Evidence and correlation confidence:** Graph request signal; exact token workload enrichment when present.
- **Detection rationale:** Detect 30+ Teams message-posting Graph requests within an hour, independently of audit availability.
- **Tuning / false positives / coverage:** Approved bots and notifications may post frequently; check audit action names.
- **Analyst investigation:** Verify posted message content in approved audit workflow and destination/chat scope.
- **Files:** [ARM JSON](templates/MG71.json) · [Detection KQL](queries/MG71.kql) · [Native authentication correlation KQL](correlations/MG71.kql).

<a id="mg72"></a>
#### MG72 — Unexpected Teams membership or app installation changes

- **Severity / schedule:** Medium | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Persistence; T1098 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [OfficeActivity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity).
- **Evidence and correlation confidence:** Graph request signal; exact token workload enrichment when present.
- **Detection rationale:** Detect Graph Teams membership/app installation changes; attach audit evidence where available.
- **Tuning / false positives / coverage:** Teams provisioning may be routine. Verify supported audit operation names.
- **Analyst investigation:** Review target team, membership/integration changes and change authorization.
- **Files:** [ARM JSON](templates/MG72.json) · [Detection KQL](queries/MG72.kql) · [Native authentication correlation KQL](correlations/MG72.kql).

### Defense evasion and anomalies

[MG73](#mg73) · [MG74](#mg74) · [MG75](#mg75) · [MG76](#mg76) · [MG77](#mg77) · [MG78](#mg78) · [MG79](#mg79) · [MG80](#mg80) · [MG81](#mg81) · [MG82](#mg82) · [MG83](#mg83) · [MG84](#mg84) · [MG85](#mg85)

<a id="mg73"></a>
#### MG73 — Conditional Access policy weakened or changed

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** DefenseEvasion; T1562 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs).
- **Evidence and correlation confidence:** Actor and time; change evidence.
- **Detection rationale:** Correlate Graph Conditional Access write to nearby policy update/deletion audit by actor; capture state hints for analyst review.
- **Tuning / false positives / coverage:** Differentiate disable, report-only, exclusion and legitimate policy hardening. Inspect modifiedProperties; not all modifications weaken security.
- **Analyst investigation:** Check before/after state, exclusions, requester, approval and subsequent authentication.
- **Files:** [ARM JSON](templates/MG73.json) · [Detection KQL](queries/MG73.kql) · [Native authentication correlation KQL](correlations/MG73.kql).

<a id="mg74"></a>
#### MG74 — Unusual security alert or incident status modification

- **Severity / schedule:** High | frequency `PT30M` | query period `P14D` | disabled by default.
- **ATT&CK:** DefenseEvasion; T1562 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AlertInfo](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/alertinfo).
- **Evidence and correlation confidence:** Novel API actor; optional object match.
- **Detection rationale:** Identify successful Graph PATCH of incident/alert resources by an app not previously seen updating security objects; correlate alert context by alert ID or actor/time where applicable.
- **Tuning / false positives / coverage:** Approved SOAR and new security tooling are expected. API alert IDs need not equal Defender AlertId; missing match is not proof.
- **Analyst investigation:** Inspect alert/incident audit history and status, classification or assignment change.
- **Files:** [ARM JSON](templates/MG74.json) · [Detection KQL](queries/MG74.kql) · [Native authentication correlation KQL](correlations/MG74.kql).

<a id="mg75"></a>
#### MG75 — Authentication policy weakened or modified

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** DefenseEvasion; T1562 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs).
- **Evidence and correlation confidence:** Actor/time and mutation evidence.
- **Detection rationale:** Detect Graph write to authentication/security-defaults policy resources plus matching successful directory policy audit by actor.
- **Tuning / false positives / coverage:** Validate the changed properties and whether security was actually weakened; approved policy rollout can trigger.
- **Analyst investigation:** Compare old/new policy and scope; inspect follow-on sign-in risks.
- **Files:** [ARM JSON](templates/MG75.json) · [Detection KQL](queries/MG75.kql) · [Native authentication correlation KQL](correlations/MG75.kql).

<a id="mg76"></a>
#### MG76 — Mass directory object deletion

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Impact; T1485 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs).
- **Evidence and correlation confidence:** Graph success plus actor/time audit; not exact per-object matching.
- **Detection rationale:** Detect 10+ successful DELETE requests against distinct user/group/application/service principal paths within 30 minutes, with nearby successful delete audit operation for the same actor.
- **Tuning / false positives / coverage:** Automated offboarding and lifecycle cleanup can be legitimate. Require matched target GUIDs where possible.
- **Analyst investigation:** Check deleted objects, recovery options, requester and automation ticket.
- **Files:** [ARM JSON](templates/MG76.json) · [Detection KQL](queries/MG76.kql) · [Native authentication correlation KQL](correlations/MG76.kql).

<a id="mg77"></a>
#### MG77 — Unexpected Intune security policy modification

- **Severity / schedule:** High | frequency `PT30M` | query period `P14D` | disabled by default.
- **ATT&CK:** DefenseEvasion; T1562 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [IntuneAuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/intuneauditlogs), [IdentityInfo](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/identityinfo).
- **Evidence and correlation confidence:** Normalized identity plus time; heuristic.
- **Detection rationale:** Match Graph writes to Intune configuration/compliance/security resource families with nearby Intune audit operation; join normalized actor UPN or application ID via IdentityInfo.
- **Tuning / false positives / coverage:** Intune Identity format and operation names vary; adapt using real events and confirm result status.
- **Analyst investigation:** Review affected policy, assignment and device compliance impact.
- **Files:** [ARM JSON](templates/MG77.json) · [Detection KQL](queries/MG77.kql) · [Native authentication correlation KQL](correlations/MG77.kql).

<a id="mg78"></a>
#### MG78 — Unexpected remote device management action

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Impact; T1485 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [IntuneAuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/intuneauditlogs).
- **Evidence and correlation confidence:** Exact GUID occurrence and time; confirm property is target device, not unrelated GUID.
- **Detection rationale:** Match managed device GUID in Graph action path to Intune audit property GUID, within 30 minutes even across hour boundaries.
- **Tuning / false positives / coverage:** Validate GUID role and IntuneResult. Sync/restart may be legitimate; HTTP acceptance does not establish execution.
- **Analyst investigation:** Verify target device, requestor and action result; accepted HTTP is not device execution proof.
- **Files:** [ARM JSON](templates/MG78.json) · [Detection KQL](queries/MG78.kql) · [Native authentication correlation KQL](correlations/MG78.kql).

<a id="mg79"></a>
#### MG79 — Graph privileged changes followed by Azure control-plane writes

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** PrivilegeEscalation, Impact; T1098 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AzureActivity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/azureactivity).
- **Evidence and correlation confidence:** Actor claims/time, not same token.
- **Detection rationale:** Correlate successful Graph permission/credential/role change to a later Azure control-plane write using actor object or app ID extracted from AzureActivity claims.
- **Tuning / false positives / coverage:** Graph and ARM resource tokens differ. Join is entity/time only; Azure operations can be routine and require actual resulting RBAC change confirmation.
- **Analyst investigation:** Inspect Azure authorization/action, target subscription and prior directory change.
- **Files:** [ARM JSON](templates/MG79.json) · [Detection KQL](queries/MG79.kql) · [Native authentication correlation KQL](correlations/MG79.kql).

<a id="mg80"></a>
#### MG80 — Graph access from a threat-intelligence IP

- **Severity / schedule:** High | frequency `PT30M` | query period `P14D` | disabled by default.
- **ATT&CK:** InitialAccess; T1078 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [ThreatIntelIndicators](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/threatintelindicators).
- **Evidence and correlation confidence:** Exact IP indicator, reputation inference.
- **Detection rationale:** Match Graph source IP against active, unrevoked, unexpired IP indicators in the current Sentinel threat intelligence table.
- **Tuning / false positives / coverage:** Indicator quality, valid time, shared infrastructure and STIX IP normalization need review; latest indicator may predate 14 days.
- **Analyst investigation:** Check indicator source, confidence and match with sign-in and workload operations.
- **Files:** [ARM JSON](templates/MG80.json) · [Detection KQL](queries/MG80.kql) · [Native authentication correlation KQL](correlations/MG80.kql).

<a id="mg81"></a>
#### MG81 — Authorization failures followed by successful API access

- **Severity / schedule:** High | frequency `PT30M` | query period `PT3H` | disabled by default.
- **ATT&CK:** CredentialAccess; T1078 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Entity/IP/resource-time sequence; no token theft assertion.
- **Detection rationale:** For each successful request, find at least ten distinct earlier 401/403 requests from the same actor/app/IP/resource family inside the previous 30 minutes, including adjacent time buckets.
- **Tuning / false positives / coverage:** New deployment retries, expired tokens, least-privilege issues, and rate limits may be common; distinguish 401/403.
- **Analyst investigation:** Verify identity, grant changes, sign-in and succeeding scope/roles.
- **Files:** [ARM JSON](templates/MG81.json) · [Detection KQL](queries/MG81.kql) · [Native authentication correlation KQL](correlations/MG81.kql).

<a id="mg82"></a>
#### MG82 — Abnormal Graph batch API usage

- **Severity / schedule:** Medium | frequency `PT30M` | query period `PT3H` | disabled by default.
- **ATT&CK:** Discovery; T1087 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Behavioral / heuristic.
- **Detection rationale:** Count requests grouped under operation IDs and distinguish large numbers of unique batches or subrequests; alert at 10 multi-request batches or 100 subrequests in 30 minutes.
- **Tuning / false positives / coverage:** SDK batching is normal; verify batch operation IDs and app baseline.
- **Analyst investigation:** Inspect each child request ID and actual resource families; parent batch success can hide child failures.
- **Files:** [ARM JSON](templates/MG82.json) · [Detection KQL](queries/MG82.kql) · [Native authentication correlation KQL](correlations/MG82.kql).

<a id="mg83"></a>
#### MG83 — Graph API request or response volume spike

- **Severity / schedule:** Medium | frequency `PT30M` | query period `P14D` | disabled by default.
- **ATT&CK:** Collection; T1213 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Behavioral / heuristic.
- **Detection rationale:** Compare 3-hour request count and response bytes to historical active 3-hour bucket average; trigger fivefold volume increase with absolute floor.
- **Tuning / false positives / coverage:** Baseline by hourly pattern and workload; API response bytes are not exact exfiltration bytes.
- **Analyst investigation:** Inspect sensitive endpoints and workload logs; distinguish approved batch job from compromise.
- **Files:** [ARM JSON](templates/MG83.json) · [Detection KQL](queries/MG83.kql) · [Native authentication correlation KQL](correlations/MG83.kql).

<a id="mg84"></a>
#### MG84 — AI application uses a privileged Graph endpoint

- **Severity / schedule:** High | frequency `PT30M` | query period `PT3H` | disabled by default.
- **ATT&CK:** PrivilegeEscalation, Collection; T1098, T1213 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), `Watchlist:MGAIApps`.
- **Evidence and correlation confidence:** Configured app attribution plus behavior.
- **Detection rationale:** Match Graph application ID to configured AI-agent/application inventory and alert when privileged claims accompany a sensitive write or bulk-sensitive read.
- **Tuning / false positives / coverage:** Populate approved and discovered AI client app IDs (not display names). Graph logs do not identify prompts or prove AI provenance.
- **Analyst investigation:** Inspect app owner, grants, requested endpoints and human authorization.
- **Files:** [ARM JSON](templates/MG84.json) · [Detection KQL](queries/MG84.kql) · [Native authentication correlation KQL](correlations/MG84.kql).

<a id="mg85"></a>
#### MG85 — Graph throttling or repeated access failures

- **Severity / schedule:** Low | frequency `PT30M` | query period `PT3H` | disabled by default.
- **ATT&CK:** Discovery; T1087 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Behavioral / heuristic.
- **Detection rationale:** Identify 30+ throttles or 50+ authentication/service failures within 30 minutes per app/actor; correlate with overall request volume.
- **Tuning / false positives / coverage:** Service outages, retry storms and business traffic can trigger; route to app operations unless other compromise signals are present.
- **Analyst investigation:** Check status distribution, affected client, retry behavior and prior baselines.
- **Files:** [ARM JSON](templates/MG85.json) · [Detection KQL](queries/MG85.kql) · [Native authentication correlation KQL](correlations/MG85.kql).

### Cross-tenant, agent and advanced compromise

[MG86](#mg86) · [MG87](#mg87) · [MG88](#mg88) · [MG89](#mg89) · [MG90](#mg90) · [MG91](#mg91) · [MG92](#mg92) · [MG93](#mg93) · [MG94](#mg94) · [MG95](#mg95) · [MG96](#mg96) · [MG97](#mg97) · [MG98](#mg98) · [MG99](#mg99) · [MG100](#mg100)

<a id="mg86"></a>
#### MG86 — Cross-tenant access policy changed

- **Severity / schedule:** High | frequency `PT30M` | query period `PT3H` | disabled by default.
- **ATT&CK:** DefenseEvasion; T1484 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Graph request signal; validate actual target and authorisation.
- **Detection rationale:** Detect successful cross-tenant access policy mutations, including default and partner settings. This is not proof that trust was weakened.
- **Tuning / false positives / coverage:** Exclude approved partner onboarding and governed access reviews only after verifying target and change ticket.
- **Analyst investigation:** Compare inbound/outbound settings and trust flags in the directory audit event; check tenant IDs.
- **Files:** [ARM JSON](templates/MG86.json) · [Detection KQL](queries/MG86.kql) · [Native authentication correlation KQL](correlations/MG86.kql).

<a id="mg87"></a>
#### MG87 — External identity provider or domain federation configuration changed

- **Severity / schedule:** High | frequency `PT30M` | query period `PT3H` | disabled by default.
- **ATT&CK:** Persistence, DefenseEvasion; T1484 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Graph request signal; validate actual target and authorisation.
- **Detection rationale:** Detect external identity provider and domain federation administration, distinct from cross-tenant policy and app redirect changes.
- **Tuning / false positives / coverage:** Approved federation migrations and IdP configuration are expected; validate actual issuer, keys and trust changes.
- **Analyst investigation:** Review directory audit old/new settings, federation provider ownership and subsequent access.
- **Files:** [ARM JSON](templates/MG87.json) · [Detection KQL](queries/MG87.kql) · [Native authentication correlation KQL](correlations/MG87.kql).

<a id="mg88"></a>
#### MG88 — Conditional Access exclusion added

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** DefenseEvasion; T1562 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs).
- **Evidence and correlation confidence:** Exact tenant + actor + policy + time; explicit added exclusion values.
- **Detection rationale:** Require policy-specific Graph write and Entra audit showing new exclusion values for users, groups, roles or applications. Compare actual old and new arrays; generic updates are handled by MG73.
- **Tuning / false positives / coverage:** Confirm audit contains complete old/new JSON; incremental or differently shaped fields may be missed. Exclusions may be approved for break-glass accounts.
- **Analyst investigation:** Inspect all audit events for the policy, actual new exclusion scope and approval.
- **Files:** [ARM JSON](templates/MG88.json) · [Detection KQL](queries/MG88.kql) · [Native authentication correlation KQL](correlations/MG88.kql).

<a id="mg89"></a>
#### MG89 — Authentication strength policy permits new method combinations

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** DefenseEvasion; T1562 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs).
- **Evidence and correlation confidence:** Exact tenant + actor + policy + time; explicit method delta.
- **Detection rationale:** Require mutation to an authentication strength policy with audit old/new method combinations. A newly permitted combination is a change candidate, not necessarily a downgrade.
- **Tuning / false positives / coverage:** Compare method combinations against the approved strength policy. Audit representation and completeness require validation.
- **Analyst investigation:** Confirm whether the new combination actually reduces phishing resistance and which CA policies reference it.
- **Files:** [ARM JSON](templates/MG89.json) · [Detection KQL](queries/MG89.kql) · [Native authentication correlation KQL](correlations/MG89.kql).

<a id="mg90"></a>
#### MG90 — SharePoint site application permission created or modified

- **Severity / schedule:** High | frequency `PT30M` | query period `PT3H` | disabled by default.
- **ATT&CK:** Persistence, PrivilegeEscalation; T1098 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Graph request signal; validate actual target and authorisation.
- **Detection rationale:** Detect successful permission POST/PATCH scoped to a SharePoint site. Site grant resource may target an app; Graph metadata does not identify recipient or role.
- **Tuning / false positives / coverage:** Expected Sites.Selected administration must be approved. Avoid equating the caller app with the permission recipient.
- **Analyst investigation:** Inspect site permissions, recipient app identity, role and approval; cross-check SharePoint administration audit.
- **Files:** [ARM JSON](templates/MG90.json) · [Detection KQL](queries/MG90.kql) · [Native authentication correlation KQL](correlations/MG90.kql).

<a id="mg91"></a>
#### MG91 — Unapproved Graph change notification subscription created

- **Severity / schedule:** High | frequency `PT30M` | query period `PT3H` | disabled by default.
- **ATT&CK:** Collection, Persistence; T1119 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), `Watchlist:MGApprovedSubscriptionApps`.
- **Evidence and correlation confidence:** Graph subscription creation + reviewed app inventory; no callback or resource proof.
- **Detection rationale:** Detect subscription creation by an app ID not listed in reviewed notification-client inventory. Resource and callback URL are in the request body, not Graph metadata.
- **Tuning / false positives / coverage:** Populate approved notification applications; an empty inventory alerts on every successful subscription creation.
- **Analyst investigation:** Inspect subscription owner, resource, notification destination and authorization via approved administration tools.
- **Files:** [ARM JSON](templates/MG91.json) · [Detection KQL](queries/MG91.kql) · [Native authentication correlation KQL](correlations/MG91.kql).

<a id="mg92"></a>
#### MG92 — Unfamiliar app modifies or reauthorizes Graph subscriptions

- **Severity / schedule:** Medium | frequency `PT30M` | query period `P14D` | disabled by default.
- **ATT&CK:** Persistence; T1098 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Graph request signal; validate actual target and authorisation.
- **Detection rationale:** Detect a successful PATCH to a subscription or reauthorization POST from an app absent from its preceding subscription modification history. Does not duplicate initial creation (MG91).
- **Tuning / false positives / coverage:** Many subscriptions renew regularly; 14 days may not cover infrequent workloads. Require an established inventory before escalating.
- **Analyst investigation:** Review subscription ownership, resource and destination; verify expected renewal.
- **Files:** [ARM JSON](templates/MG92.json) · [Detection KQL](queries/MG92.kql) · [Native authentication correlation KQL](correlations/MG92.kql).

<a id="mg93"></a>
#### MG93 — Unusual Graph delta-query collection

- **Severity / schedule:** Medium | frequency `PT30M` | query period `P14D` | disabled by default.
- **ATT&CK:** Collection; T1119 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Graph request signal; validate actual target and authorisation.
- **Detection rationale:** Detect 30 or more successful delta-read requests in an hour by actor/app/resource family when no previous delta reads for that family appear in the older 14-day baseline.
- **Tuning / false positives / coverage:** Normal synchronization apps use delta queries. Track baseline and approved clients; do not expose opaque delta tokens.
- **Analyst investigation:** Review request family, historical sync jobs and related workload audit; delta reads do not prove collected data.
- **Files:** [ARM JSON](templates/MG93.json) · [Detection KQL](queries/MG93.kql) · [Native authentication correlation KQL](correlations/MG93.kql).

<a id="mg94"></a>
#### MG94 — Emergency access identity uses Microsoft Graph

- **Severity / schedule:** High | frequency `PT30M` | query period `PT3H` | disabled by default.
- **ATT&CK:** InitialAccess, PrivilegeEscalation; T1078 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), `Watchlist:MGEmergencyAccounts`.
- **Evidence and correlation confidence:** Graph request signal; validate actual target and authorisation.
- **Detection rationale:** Alert on any successful Graph request by a configured emergency access user. This watchlist is separate from ordinary priority identities.
- **Tuning / false positives / coverage:** Maintain only emergency user Entra object IDs. Routine tests should be documented, not silently excluded.
- **Analyst investigation:** Verify emergency access approval, sign-in state, token and action.
- **Files:** [ARM JSON](templates/MG94.json) · [Detection KQL](queries/MG94.kql) · [Native authentication correlation KQL](correlations/MG94.kql).

<a id="mg95"></a>
#### MG95 — High-impact workload identity uses new network after risk event

- **Severity / schedule:** High | frequency `PT30M` | query period `P14D` | disabled by default.
- **ATT&CK:** CredentialAccess, Collection; T1078 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AADServicePrincipalRiskEvents](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadserviceprincipalriskevents).
- **Evidence and correlation confidence:** New network + exact SP/app/time risk event; not proof of compromise.
- **Detection rationale:** Require a successful app-only high-impact Graph request on a new IPv4 /24 or IPv6 /64, established historical SP activity, and a prior active medium/high service principal risk event. Distinct from generic new IP and risk snapshot rules.
- **Tuning / false positives / coverage:** Cloud egress rotation and risk-event lateness matter. Risk source has workspace TenantId, not a resource tenant; enforce single-resource-tenant boundary.
- **Analyst investigation:** Check risk type, credential history, network ownership and actual permission usage.
- **Files:** [ARM JSON](templates/MG95.json) · [Detection KQL](queries/MG95.kql) · [Native authentication correlation KQL](correlations/MG95.kql).

<a id="mg96"></a>
#### MG96 — Deleted application or service principal restored

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Persistence; T1098 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs).
- **Evidence and correlation confidence:** Exact tenant + actor + target ID + restore audit.
- **Detection rationale:** Detect successful directory deleted-item restore, with corresponding audit confirming that the restored object is an application or service principal. Not credential rotation.
- **Tuning / false positives / coverage:** Restore during recovery may be legitimate; audit type and action names vary.
- **Analyst investigation:** Confirm restored object, prior deletion, current credentials, owners and grants.
- **Files:** [ARM JSON](templates/MG96.json) · [Detection KQL](queries/MG96.kql) · [Native authentication correlation KQL](correlations/MG96.kql).

<a id="mg97"></a>
#### MG97 — Graph synchronization job change followed by provisioning

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Persistence, PrivilegeEscalation; T1136 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AADProvisioningLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadprovisioninglogs).
- **Evidence and correlation confidence:** Tenant + SP + chronological provisioning, not per-object proof.
- **Detection rationale:** Correlate Graph service principal synchronization job writes with successful provisioning for the same service principal in the following six hours. Anchor on the actual provisioning and request time.
- **Tuning / false positives / coverage:** Provisioning ServicePrincipal JSON shape is tenant-dependent; verify object ID mapping. Normal provisioning and job lifecycle often trigger.
- **Analyst investigation:** Review job ID, provisioning targets, configuration delta and admin approval.
- **Files:** [ARM JSON](templates/MG97.json) · [Detection KQL](queries/MG97.kql) · [Native authentication correlation KQL](correlations/MG97.kql).

<a id="mg98"></a>
#### MG98 — Entra agent identity or blueprint configuration mutation

- **Severity / schedule:** High | frequency `PT30M` | query period `PT3H` | disabled by default.
- **ATT&CK:** Persistence, PrivilegeEscalation; T1098 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), `Watchlist:MGAgentIdentities`.
- **Evidence and correlation confidence:** Graph request signal; validate actual target and authorisation.
- **Detection rationale:** Detect typed agent API mutations and Graph writes targeting inventory-verified agent app or service-principal IDs. General AI-client API behavior remains MG84.
- **Tuning / false positives / coverage:** Keep application/service principal object IDs (not client IDs) current. Typed creation and inventory-based update are different evidence.
- **Analyst investigation:** Review agent blueprint, sponsors, owners and permissions; validate agent entity type using authoritative Entra inventory.
- **Files:** [ARM JSON](templates/MG98.json) · [Detection KQL](queries/MG98.kql) · [Native authentication correlation KQL](correlations/MG98.kql).

<a id="mg99"></a>
#### MG99 — Microsoft MCP Server for IT Admins sensitive Graph activity

- **Severity / schedule:** High | frequency `PT30M` | query period `PT3H` | disabled by default.
- **ATT&CK:** Collection, PrivilegeEscalation; T1213 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Graph request signal; validate actual target and authorisation.
- **Detection rationale:** Monitor the Microsoft-documented MCP client AppId and detect successful sensitive writes or a burst of at least 30 sensitive reads in 30 minutes. Distinct attribution, independent of the generic AI watchlist.
- **Tuning / false positives / coverage:** Verify Microsoft AppId and deployment cloud; authorized administration can be extensive. Logs do not include prompts, intent or tool arguments.
- **Analyst investigation:** Confirm operator, tool authorization, actual API requests and change ticket.
- **Files:** [ARM JSON](templates/MG99.json) · [Detection KQL](queries/MG99.kql) · [Native authentication correlation KQL](correlations/MG99.kql).

<a id="mg100"></a>
#### MG100 — Risk event, privileged directory change and sensitive Graph access

- **Severity / schedule:** High | frequency `PT30M` | query period `P7D` | disabled by default.
- **ATT&CK:** PrivilegeEscalation, Collection; T1078, T1213 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AADUserRiskEvents](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aaduserriskevents).
- **Evidence and correlation confidence:** Same user, tenant of both Graph requests and three-stage time sequence; risk event identity match.
- **Detection rationale:** Require a medium/high active user risk event, later identity-related Graph write, and subsequent sensitive Graph access by the same user in the same resource tenant. The write stage includes selected administrative routes and excludes POST lookups such as getByIds. Verify actual changes in AuditLogs.
- **Tuning / false positives / coverage:** Risk source does not carry resource tenant ID; enforce single tenant. Risk events can be delayed; service operators may act legitimately.
- **Analyst investigation:** Inspect risk type, privileged mutation target, separate sensitive request and token evidence; do not infer causality from chronology alone.
- **Files:** [ARM JSON](templates/MG100.json) · [Detection KQL](queries/MG100.kql) · [Native authentication correlation KQL](correlations/MG100.kql).

## Additional native correlation pivots

### A. Shared authentication enrichment used in every per-rule correlation file

The complete `correlations/MGxx.kql` files contain the detection's let declarations followed by its final pipeline wrapped in `let Hits = materialize(...);` and then the native token join below. Paste a complete file to execute it. This block alone expects Hits to exist.

```kusto
let CorrelationAuth = union isfuzzy=true
    SigninLogs, AADNonInteractiveUserSignInLogs,
    AADServicePrincipalSignInLogs, AADManagedIdentitySignInLogs, ADFSSignInLogs
| where TimeGenerated >= ago(7d)
| extend CtxToken=tostring(column_ifexists("UniqueTokenIdentifier",""))
| where isnotempty(CtxToken)
| project CtxToken, CtxAuthTime=coalesce(todatetime(column_ifexists("CreatedDateTime",datetime(null))),TimeGenerated),
    CtxAuthIP=tostring(column_ifexists("IPAddress","")),
    CtxAuthApp=tostring(column_ifexists("AppId","")),
    CtxAuthUser=tostring(column_ifexists("UserPrincipalName","")),
    CtxAuthSource=tostring(column_ifexists("Type","")),
    CtxAuthAgent=tostring(column_ifexists("UserAgent","")),
    CtxAuthRisk=tostring(column_ifexists("RiskLevelDuringSignIn","")),
    CtxAuthSession=tostring(column_ifexists("SessionId","")),
    CtxAuthCA=tostring(column_ifexists("ConditionalAccessStatus",""))
| summarize arg_max(CtxAuthTime,*) by CtxToken;
Hits
| join kind=leftouter CorrelationAuth on $left.SignInActivityId == $right.CtxToken
| extend CtxExactTokenMatch=isnotempty(CtxToken),
    CtxIPMismatch=iff(isnotempty(CtxAuthIP) and isnotempty(IPAddress), NormalizedIP != coalesce(tostring(parse_ipv6(CtxAuthIP)),CtxAuthIP), bool(null))
| order by TimeGenerated desc
```

### B. Token and session match to Microsoft 365 auditing

This query searches exact token IDs plus broader session IDs in independently labelled branches. Do not assume one workload record corresponds to precisely one Graph call.

```kusto
let Graph = MicrosoftGraphActivityLogs
| where TimeGenerated > ago(1d)
| project GraphTime=TimeGenerated, UserId, AppId, ServicePrincipalId,RequestId,RequestUri,
    SignInActivityId,SessionId,IPAddress;
let Office = OfficeActivity
| where TimeGenerated > ago(1d)
| extend OfficeToken=tostring(AppAccessContext.UniqueTokenId),
         OfficeSession=tostring(AppAccessContext.AADSessionId)
| project OfficeTime=TimeGenerated,OfficeToken,OfficeSession,Operation,OfficeWorkload,OfficeUser=UserId,OfficeObjectId;
union
 (Graph | where isnotempty(SignInActivityId) | join kind=inner (Office|where isnotempty(OfficeToken)) on $left.SignInActivityId==$right.OfficeToken | extend MatchKind="Exact token"),
 (Graph | where isnotempty(SessionId) | join kind=inner (Office|where isnotempty(OfficeSession)) on $left.SessionId==$right.OfficeSession | extend MatchKind="Session context")
| where abs(datetime_diff("minute",GraphTime,OfficeTime)) <= 120
```

### C. Entra device to Defender endpoint Graph-network traffic

Requires DeviceInfo and DeviceNetworkEvents in the same analytics workspace. Do not match Entra DeviceId directly to Defender DeviceId. This is corroborating device/time evidence, not exact HTTP request attribution.

```kusto
let D = DeviceInfo|where TimeGenerated > ago(14d) and isnotempty(AadDeviceId)
| summarize arg_max(TimeGenerated,*) by AadDeviceId
| project EntraDevice=AadDeviceId, EndpointDevice=DeviceId,DeviceName;
let N=DeviceNetworkEvents|where TimeGenerated > ago(1d)
| where RemoteUrl has "graph.microsoft.com"
| project NetTime=TimeGenerated,EndpointDevice=DeviceId, RemoteUrl,InitiatingProcessFileName,InitiatingProcessAccountObjectId;
MicrosoftGraphActivityLogs
| where TimeGenerated > ago(1d) and isnotempty(DeviceId)
| join kind=inner D on $left.DeviceId==$right.EntraDevice
| join kind=inner N on EndpointDevice
| where abs(datetime_diff("minute",TimeGenerated,NetTime)) <= 15
| project TimeGenerated,NetTime,DeviceName,AppId,UserId,RequestUri,RemoteUrl,InitiatingProcessFileName,InitiatingProcessAccountObjectId
```

### D. Defender-native Graph investigation

Execute in Defender advanced hunting, not automatically as a Sentinel ARM rule. In this query GraphAPIAuditEvents and EntraIdSignInEvents have Defender schema names (Timestamp, ApplicationId, AccountObjectId, etc.).

```kusto
let Auth=EntraIdSignInEvents
| where Timestamp > ago(7d) and isnotempty(UniqueTokenId)
| project UTI=UniqueTokenId,AuthTime=Timestamp,SignInIP=IPAddress,SessionId;
GraphAPIAuditEvents
| where Timestamp > ago(1d) and isnotempty(UniqueTokenIdentifier)
| join kind=leftouter Auth on $left.UniqueTokenIdentifier==$right.UTI
| project Timestamp,AuthTime,RequestId,AccountObjectId,ApplicationId,ServicePrincipalId,IpAddress,SignInIP,SessionId,TargetWorkload,RequestUri,ResponseStatusCode
```

EntraIdSpnSignInEvents provides workload sign-in context where available. OAuthAppInfo and CloudAppEvents offer OAuth application and workload enrichment. To review publisher-risk apps directly in Defender advanced hunting (MG25 watchlist seed), use:

```kusto
OAuthAppInfo
| where Timestamp > ago(14d) and isnotempty(OAuthAppId)
| summarize arg_max(Timestamp,*) by OAuthAppId
| extend VerifiedPublisherId=tostring(VerifiedPublisher.VerifiedPublisherId)
| where isempty(VerifiedPublisherId)
| project OAuthAppId, ServicePrincipalId, AppName, AppOrigin, PrivilegeLevel, VerifiedPublisherId
```

Review the inventory and exclude approved internal applications before exporting the Key entries. A missing publisher identifier is a review flag, not proof of compromise. This Defender-only query is not assumed to be available in the Sentinel workspace. For a real incident, compare provider alert evidence, exact token or session where populated, account ID, app ID and scoped time. Use identity and app IDs—not display names—and do not correlate workload identity to a human user by assuming their IDs are the same.

### E. Enriched Microsoft 365 audit and risk event linkage

Where Global Secure Access exports EnrichedMicrosoft365AuditLogs, exact `UniqueTokenId` matches are useful; filter records with nonempty tokens and match to Graph SignInActivityId. For user/service principal risk events, first match risk event CorrelationId to the aligned Entra sign-in CorrelationId (where populated), then the sign-in UniqueTokenIdentifier to the Graph SignInActivityId. IP-only matching to NetworkAccessTraffic is weaker; use device/user context, destination hostname and time.

```kusto
let Risk=AADUserRiskEvents
| where TimeGenerated > ago(7d) and isnotempty(CorrelationId)
| project RiskCorrelation=CorrelationId, RiskType=RiskEventType, RiskTime=ActivityDateTime;
let Auth=SigninLogs|where TimeGenerated > ago(7d)
| where isnotempty(CorrelationId) and isnotempty(UniqueTokenIdentifier)
| join kind=inner Risk on $left.CorrelationId==$right.RiskCorrelation
| project RiskToken=UniqueTokenIdentifier, RiskType,RiskTime,SignInUser=UserId,SignInIP=IPAddress;
MicrosoftGraphActivityLogs
| where TimeGenerated > ago(1d) and isnotempty(SignInActivityId)
| join kind=inner Auth on $left.SignInActivityId==$right.RiskToken
| project TimeGenerated,UserId,AppId,RequestUri,RequestMethod,SignInIP,IPAddress,RiskType,RiskTime
```

### F. CloudAppEvents OAuth application and account correlation

Use app ID plus actor (for delegated activity) and time. The app ID and account mapping do not prove a shared token. CloudAppEvents OAuthAppId may be absent from some Sentinel ingestion versions; if so this query deliberately returns no match until a supported schema is available. In Defender advanced hunting, use Timestamp instead of TimeGenerated.

```kusto
let Cloud = CloudAppEvents
| where TimeGenerated > ago(1d)
| extend CloudApp=tostring(column_ifexists("OAuthAppId",""))
| where isnotempty(CloudApp)
| project CloudTime=TimeGenerated, CloudApp, CloudUser=AccountObjectId, CloudAction=ActionType, CloudApplication=Application, CloudIP=IPAddress;
MicrosoftGraphActivityLogs
| where TimeGenerated > ago(1d) and isnotempty(AppId) and isnotempty(UserId)
| join kind=inner Cloud on $left.AppId==$right.CloudApp, $left.UserId==$right.CloudUser
| where abs(datetime_diff("minute",TimeGenerated,CloudTime))<=30
| project TimeGenerated,CloudTime,UserId,AppId,RequestUri,RequestMethod,CloudApplication,CloudAction,IPAddress,CloudIP
```

### G. Enriched Microsoft 365 audit records by exact token

Requires Global Secure Access enriched Microsoft 365 audit records where exported. Office audit and enriched audit sources can overlap; avoid double counting.

```kusto
let Work = EnrichedMicrosoft365AuditLogs
| where TimeGenerated > ago(1d) and isnotempty(UniqueTokenId)
| project WorkToken=UniqueTokenId,WorkTime=TimeGenerated,Workload,Operation,WorkUser=UserId,ResultStatus,ObjectId;
MicrosoftGraphActivityLogs
| where TimeGenerated > ago(1d) and isnotempty(SignInActivityId)
| join kind=inner Work on $left.SignInActivityId==$right.WorkToken
| where abs(datetime_diff("minute",TimeGenerated,WorkTime))<=120
| project TimeGenerated,WorkTime,UserId,AppId,RequestUri,Workload,Operation,WorkUser,ResultStatus,ObjectId
```

### H. Global Secure Access traffic by Graph IP and destination

Network and API logs can observe different egress IPs. The following is the weak IP/time association, not device or token proof.

```kusto
let Net=NetworkAccessTraffic
| where TimeGenerated > ago(1d)
| where DestinationUrl has "graph.microsoft.com" and isnotempty(SourceIp)
| project NetTime=TimeGenerated, NetIP=SourceIp, DestinationUrl, NetAction=Action, NetDevice=DeviceId;
MicrosoftGraphActivityLogs
| where TimeGenerated > ago(1d) and isnotempty(IPAddress)
| join kind=inner Net on $left.IPAddress==$right.NetIP
| where abs(datetime_diff("minute",TimeGenerated,NetTime))<=5
| project TimeGenerated,NetTime,UserId,AppId,RequestUri,IPAddress,DestinationUrl,NetAction,NetDevice
```

### I. Directory actor / target confirmation

For write requests containing an object GUID, correlate the same actor and exact target GUID with a nearby successful Entra audit event. TargetResource ID semantics differ by operation, e.g., application registration GUID vs application/client ID.

```kusto
let A=AuditLogs
| where TimeGenerated>ago(1d) and (Result=~"success" or ResultType=~"Success")
| mv-expand Target=TargetResources
| extend AuditActor=coalesce(tostring(InitiatedBy.user.id),tostring(InitiatedBy.app.servicePrincipalId),tostring(InitiatedBy.app.appId)), AuditTarget=tolower(tostring(Target.id))
| where isnotempty(AuditActor) and isnotempty(AuditTarget)
| project AuditTime=TimeGenerated,AuditActor,AuditTarget,AuditName=OperationName,Modified=tostring(Target.modifiedProperties);
MicrosoftGraphActivityLogs
| where TimeGenerated>ago(1d) and ResponseStatusCode between (200 .. 299) and RequestMethod in~ ("POST","PATCH","PUT","DELETE")
| extend Actor=coalesce(UserId,ServicePrincipalId,AppId)
| join kind=inner A on $left.Actor==$right.AuditActor
| where abs(datetime_diff("minute",TimeGenerated,AuditTime))<=30 and tolower(RequestUri) contains AuditTarget
| project TimeGenerated,AuditTime,UserId,AppId,RequestUri,RequestId,AuditTarget,AuditName,Modified
```

### J. Service principal risk event to Graph token

Requires workload identity risk events and service principal authentication; exact sign-in CorrelationId match followed by exact Graph token join.

```kusto
let Risks=AADServicePrincipalRiskEvents
| where TimeGenerated>ago(7d) and isnotempty(CorrelationId)
| project RiskCorrelation=CorrelationId, RiskEventType, RiskTime=ActivityDateTime,RiskState;
let Auth=AADServicePrincipalSignInLogs
| where TimeGenerated>ago(7d) and isnotempty(CorrelationId) and isnotempty(UniqueTokenIdentifier)
| join kind=inner Risks on $left.CorrelationId==$right.RiskCorrelation
| project RiskToken=UniqueTokenIdentifier, RiskEventType,RiskTime,RiskState,AuthSP=ServicePrincipalId;
MicrosoftGraphActivityLogs
| where TimeGenerated>ago(1d) and isnotempty(SignInActivityId)
| join kind=inner Auth on $left.SignInActivityId==$right.RiskToken
| project TimeGenerated,ServicePrincipalId,AppId,RequestUri,RequestMethod,ResponseStatusCode,RiskEventType,RiskTime,RiskState
```

### K. Investigation decision guide

1. Establish token or session context, source IP/time and actor ID. Check authorization, MFA and risk state; Graph serving region is not caller location.
2. Confirm application object, owner, publisher, service principal and credential history. Validate actor vs. affected target and business justification.
3. Confirm actual downstream workload audit action, target data, sensitivity label and actual success; API acceptance does not always equal completion.
4. Correlate URL click, endpoint/device evidence, Defender alert and Azure/Intune activity only at supported identity/session/target/time granularity. Do not infer causality solely from temporal proximity.
5. Preserve relevant event IDs and protected evidence; perform response and containment through approved incident process.

## v2.1 operations and additional native correlations

Use the [direct KQL index](docs/COVERAGE.md#matrix) to open either standalone query for any rule. Run the [six additional hunts](pivots/README.md) for role claims, identity providers, beta APIs, Conditional Access, request tracing, duration and Defender workload tokens. No new scheduled rule IDs are introduced.

For the [synthetic route test](checks/routes.kql), a correct result has zero rows. It tests absolute and relative URIs, version prefixes, query strings, fragments and encoded file paths. A 302 redirect on a recognized drive content route counts as a request in MG63, MG65 and MG69. It never counts as downloaded payload bytes in MG64. The ten rules with a full day of preceding audit evidence scan 27 hours under a two-day query period.

The optional workload export covers MG51–55, MG58–60, MG62–64, MG68 and MG70–72. It omits only the optional Office evidence from those hunting queries. MG58 still requires AuditLogs. MG56, MG61, MG65–67 and MG69 rely on actual Office evidence and have no fallback. Use the standard query when the table is available.

~~~bash
python3 export_pack.py --format markdown
python3 export_pack.py --format without-office
python3 live_validate.py --subscription SUB --workspace-id WORKSPACE_GUID --extras
~~~

The first command produces exports/MicrosoftGraph-KQL-Catalog-v2.1.md with the full KQL and per-rule explanations. The second writes exports/without-office/. The third prints a read-only plan for 13 operations queries, five Sentinel hunts and the route test. Review cost and the 91-day baseline scope before adding --execute --count. Run the Defender hunt separately in advanced hunting.

[Graph file content](https://learn.microsoft.com/graph/api/driveitem-get-content?view=graph-rest-1.0) · [Teams channel export](https://learn.microsoft.com/graph/api/channel-getallmessages?view=graph-rest-1.0) · [Entra audit names](https://learn.microsoft.com/entra/identity/monitoring-health/reference-audit-activities) · [Kusto URL parsing](https://learn.microsoft.com/kusto/query/parse-url-function)

See [operational guide](docs/OPERATIONS.md), [coverage matrix and outstanding gaps](docs/COVERAGE.md), [health checks](operations/README.md), [investigation workbook](workbook/README.md) and [enrichment playbook](playbook/README.md). The base rule templates remain disabled and use static severity; the optional risk and incident-grouping exports are deliberate opt-ins. No workbook, playbook, rule or automation is deployed automatically.

## References

The following Microsoft documentation was used for schema and design verification. Exact event values, query evaluation, permissions and content availability remain tenant-dependent.

- [Graph activity overview, costs and delivery limitations](https://learn.microsoft.com/en-us/graph/microsoft-graph-activity-logs-overview)
- [Entra linkable identifiers and documented token joins](https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-authentication-track-linkable-identifiers)
- [Threat hunting with Microsoft Graph activity logs](https://techcommunity.microsoft.com/blog/microsoftsecurityexperts/hunting-with-microsoft-graph-activity-logs/4234632/)
- [Entra application permission audit activities](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/app-perms-audit-logs)
- [Entra audit activities reference](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities)
- [Microsoft Purview audit activity reference](https://learn.microsoft.com/en-us/purview/audit-log-activities)
- [Management Activity API AppAccessContext schema](https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-schema)
- [App governance native detection examples](https://learn.microsoft.com/en-us/defender-cloud-apps/app-governance-anomaly-detection-alerts)
- [Sentinel alertRules resource API (2024-03-01)](https://learn.microsoft.com/en-us/azure/templates/microsoft.securityinsights/2024-03-01/alertrules)
- [Scheduled analytics rule configuration](https://learn.microsoft.com/en-us/azure/sentinel/scheduled-rules-overview)
- [Handling ingestion delay](https://learn.microsoft.com/en-us/azure/sentinel/ingestion-delay)
- [Defender GraphAPIAuditEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-graphapiauditevents-table)
- [Defender EntraIdSignInEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-entraidsigninevents-table)
- [Defender EntraIdSpnSignInEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-entraidspnsigninevents-table)
- [CloudAppEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-cloudappevents-table)
- [Global Secure Access traffic](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/networkaccesstraffic)
- [EnrichedMicrosoft365AuditLogs schema](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/enrichedmicrosoft365auditlogs)
- [KQL geo_info_from_ip_address](https://learn.microsoft.com/en-us/kusto/query/geo-info-from-ip-address-function)
- [Sentinel entity identifiers](https://learn.microsoft.com/en-us/azure/sentinel/entities-reference)
- [Azure CLI Logs query validation](https://learn.microsoft.com/en-us/cli/azure/monitor/log-analytics#az-monitor-log-analytics-query)
- [Purview sharing audit target types](https://learn.microsoft.com/en-us/purview/audit-log-sharing)
- [Microsoft Sentinel audit grant role reference](https://github.com/Azure/Azure-Sentinel/blob/master/Detections/AuditLogs/ServicePrincipalAssignedAppRoleWithSensitiveAccess.yaml)
- [Microsoft Entra Agent ID logs](https://learn.microsoft.com/en-us/entra/agent-id/sign-in-audit-logs-agents)
- [Authentication strength combinations action](https://learn.microsoft.com/en-us/graph/api/authenticationstrengthpolicy-updateallowedcombinations)
- [GitHub README size limit](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-readmes)

### Table references

- [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs)
- [SigninLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs)
- [AADNonInteractiveUserSignInLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadnoninteractiveusersigninlogs)
- [AADServicePrincipalSignInLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadserviceprincipalsigninlogs)
- [AADManagedIdentitySignInLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadmanagedidentitysigninlogs)
- [ADFSSignInLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/adfssigninlogs)
- [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs)
- [AADRiskyUsers](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadriskyusers)
- [AADRiskyServicePrincipals](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadriskyserviceprincipals)
- [OfficeActivity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity)
- [IdentityInfo](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/identityinfo)
- [DeviceInfo](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/deviceinfo)
- [UrlClickEvents](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/urlclickevents)
- [EmailEvents](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/emailevents)
- [AlertInfo](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/alertinfo)
- [AlertEvidence](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/alertevidence)
- [OAuthAppInfo](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-oauthappinfo-table)
- [IntuneAuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/intuneauditlogs)
- [AzureActivity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/azureactivity)
- [ThreatIntelIndicators](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/threatintelindicators)
- [AADProvisioningLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadprovisioninglogs)
- [AADUserRiskEvents](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aaduserriskevents)
- [AADServicePrincipalRiskEvents](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadserviceprincipalriskevents)
- [CloudAppEvents](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/cloudappevents)
- [BehaviorAnalytics](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/behavioranalytics)
- [DeviceNetworkEvents](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/devicenetworkevents)
- [DeviceProcessEvents](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/deviceprocessevents)
- [SecurityAlert](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityalert)
- [SecurityIncident](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityincident)

### Validation statement

Local checks verify inventory, deterministic IDs, JSON structure, template/query equivalence, dependency declarations, schedules, disabled defaults, lexical balance, documented column contracts for 28 Azure Monitor tables, and synthetic route/permission/regression assertions. GitHub Actions also uses Microsoft.Azure.Kusto.Language to check syntax and column references against 34 typed table schemas. The watchlist helper is modeled with SearchKey. These checks do not execute KQL. They do not replace Azure ARM validation, Kusto compilation, connector/licensing checks or tenant execution. No live environment was accessed. See validation-report.txt.
