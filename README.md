# Microsoft Graph activity logs — detection engineering pack

**Version:** 1.1.0 | **Documentation date:** 2026-12-18 | **Target:** Microsoft Sentinel scheduled analytics rules (Azure Monitor / Log Analytics)

> Status: **engineering candidates, disabled by default**. This pack implements 85 proposed use cases from the preceding catalogue. It is not a Microsoft-maintained rule collection and is not certified or tenant-tested. There are 85 separate ARM templates plus an optional aggregate template; review the [v1.1 audit report](REVIEW.md) before using a rule.  a deployment can create or update analytics rules but does not enable collection, install connectors, create watchlists, or establish permission to access data. Do not deploy blindly to production. Some low-coverage correlations intentionally require the matching audit event; a missing match is not evidence that a behavior did not occur.

## Contents

- [Architecture and prerequisites](#architecture-and-prerequisites)
- [Native correlation model](#native-correlation-model)
- [Deployment and testing](#deployment-and-testing)
- [Rule catalogue and full KQL](#rule-catalogue-and-full-kql)
- [Additional native correlation pivots](#additional-native-correlation-pivots)
- [References](#references)

### Directory layout

```text
README.md                    Full operational documentation, rule explanations and KQL
manifest.json / manifest.csv Coverage, source dependencies and rule metadata
queries/MG01.kql ... MG85.kql
correlations/MG01.kql ... MG85.kql  Full detection + token-linked sign-in investigator
templates/MG01.json ... MG85.json   Individual ARM deployments
deploy-all.json                     Optional aggregate ARM deployment (85 resources)
parameters.example.json             Existing workspace parameter example
deploy.py                           Optional guarded Azure CLI deployment helper
watchlists/                         Four example inventory CSVs + setup notes
validate.py                         Local structure/inventory checker
validation-report.txt               Offline checks and limitations
REVIEW.md                           Detailed v1.1 rule-by-rule audit
schema-snapshot.json                Published source column names/types, date and provenance
test_review.py                      Offline source contracts and synthetic regression cases
live_validate.py                    Opt-in query validation in your Azure workspace
docs/CORRELATION-CATALOG.md         Full per-rule correlation KQL in one document
review_rules.py                     Reproducible v1.1 corrections
build.py                            Reproducible source generator
```

## Architecture and prerequisites

1. Enable Microsoft Entra **MicrosoftGraphActivityLogs** diagnostic export to a Sentinel-enabled Log Analytics workspace. Entra ID P1/P2, the appropriate administrator role and an Azure destination are needed. Monitor Azure data costs; Graph can be high volume.
2. For correlation, configure interactive/non-interactive sign-ins, service principal and managed identity sign-ins, Entra directory audit logs, and risk logs as licensed. ADFS sign-ins are optional. Use Microsoft 365 connector/Purview auditing for OfficeActivity where needed.
3. Deploy Defender products and their Sentinel integration/raw-event streaming if using IdentityInfo, DeviceInfo, AlertInfo, AlertEvidence, UrlClickEvents or EmailEvents. Enable UEBA for Sentinel IdentityInfo. Verify that each table and required columns are queryable **from the actual scheduled rule workspace**, not merely in Defender advanced hunting. OAuthAppInfo is Defender app-governance telemetry; MG25 now uses a configured native Sentinel watchlist populated from reviewed app inventory rather than presuming that Defender-only table exists in Log Analytics.
4. Configure Azure Activity export from relevant subscriptions, Intune diagnostic export where MG77–78 are needed, and threat intelligence ingestion for MG80.
5. Import the optional watchlists described in `watchlists/` with alias matching the file stem and SearchKey set to the Key column. Populate real organization values and remove the dummy row.
6. Use an Analytics table plan and appropriate retention for required joins and lookbacks. Query access to tables in Defender XDR alone does not make them available to a Sentinel ARM scheduled rule. Risk/activity inventory or audit operation coverage can vary with licensing and feature configuration.

**Data boundary:** A single Entra resource tenant per workspace is assumed. The Graph `AadTenantId` is the Entra tenant; `TenantId` commonly identifies the workspace. When multiple tenants share a workspace, partition every correlation by the appropriate resource tenant identifier; never use an object/app ID or token alone for cross-tenant attribution. The rule pack is intentionally not configured for cross-workspace queries. Requests with absent RequestId or actor key are excluded. Every detection deduplicates Graph rows by resource tenant and request ID before counting; high-volume tenants should profile the query cost.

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

- 30-minute frequency and 3-hour recent Graph window are uniform starting values. Longer query periods (1/7/14 days) make audit, identity snapshots and baselines available. The queries explicitly filter each source. 14 days is the initial scheduled analytics lookback limit; longer historical inventories need a managed summary or hunting workflow outside these templates.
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

**4. Optional full deployment.** `deploy-all.json` contains all 85 rules and defaults to disabled. Do not deploy it unless the entire pack's dependencies are confirmed available; provider/query checks may reject missing dependencies even when disabled. Individual templates are recommended for tenant-specific selection. No tenant has been accessed or altered during creation of this pack.

**5. Confirm and monitor.** In Sentinel Analytics, confirm installed names and state, validate schemas, run a small authorized test, verify alert entity mappings and grouping. Review disabled rules and gaps. Export current templates before modifying deployed rules.

### Recommended priority

First validate rules MG01–05, MG09–10, MG13–17, MG21, MG39–42, MG46–49, MG55–56, MG58, MG63, MG68 and MG73. Start with token/session or confirmed audit evidence; baseline behavioral volume before production. In-app governance built-in detections cover suspicious Graph mail/data/Teams activity and credential-change anomalies; correlate their alerts rather than treating independent detections as entirely separate incidents.

## Rule catalogue and full KQL

Every candidate is paired with an individual ARM JSON deployment, an unmodified KQL detection and a complete secondary authentication correlation KQL. Detection queries are embedded below for portability. All detection queries are embedded below. For complete per-rule authentication correlation KQL, see [the correlation catalogue](docs/CORRELATION-CATALOG.md) or the individual KQL file linked under each detection. The separate catalogue prevents GitHub truncating the README beyond 500 KiB. Additional native event joins already present in detection KQL are explicitly described. Source lists below are detection dependencies; the optional auth enrichment also needs at least one Entra sign-in source. `Watchlist:` marks tenant-configured data, not a log table.

### Identity and token abuse

| ID | Candidate | Severity | Extra detection dependencies |
|---|---|---|---|
| [MG01](#mg01) | Same access token used from multiple IPs | High | Graph only |
| [MG02](#mg02) | Graph IP differs from token issuance IP | Medium | SigninLogs, AADNonInteractiveUserSignInLogs, AADServicePrincipalSignInLogs, AADManagedIdentitySignInLogs, ADFSSignInLogs |
| [MG03](#mg03) | Same token observed in multiple countries | High | Graph only |
| [MG04](#mg04) | Same session exhibits unusual client characteristics | High | Graph only |
| [MG05](#mg05) | Risky sign-in followed by Graph access | High | SigninLogs, AADNonInteractiveUserSignInLogs |
| [MG06](#mg06) | Risky user accessing sensitive resources | High | AADRiskyUsers |
| [MG07](#mg07) | New IP address for established actor and app | Medium | Graph only |
| [MG08](#mg08) | Unfamiliar device accessing sensitive resources | Medium | DeviceInfo |
| [MG09](#mg09) | Phishing click followed by Graph access | High | IdentityInfo, UrlClickEvents |
| [MG10](#mg10) | Token theft alert followed by Graph access | High | AlertInfo, AlertEvidence |
| [MG11](#mg11) | Pre-revocation token accesses Graph after grace period | High | AuditLogs |
| [MG12](#mg12) | New user-agent for established app | Medium | Graph only |

<a id="mg01"></a>
#### MG01 — Same access token used from multiple IPs

- **Severity / schedule:** High | frequency `PT30M` | query period `PT3H` | disabled by default.
- **ATT&CK:** CredentialAccess; T1528, T1550 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Exact same token; abuse inference heuristic.
- **Detection rationale:** Find a token that made successful calls from at least two distinct IPs within 30 minutes; the representative request is the latest one.
- **Tuning / false positives / coverage:** Exclude known proxy egress pools and distributed service infrastructure; consider ASN and network type before escalating.
- **Analyst investigation:** Compare token issuance IP, client, device, and user agent; verify whether both IPs are expected.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG01.json) · [Detection KQL](queries/MG01.kql) · [Full native authentication correlation KQL](correlations/MG01.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
Success
| where isnotempty(SignInActivityId) and isnotempty(IPAddress)
| summarize IPCount=dcount(NormalizedIP), IPs=make_set(NormalizedIP,50),
    arg_max(TimeGenerated, *) by AadTenantId, SignInActivityId, Bucket=bin(TimeGenerated,30m)
| where IPCount >= 2
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG01.kql).

<a id="mg02"></a>
#### MG02 — Graph IP differs from token issuance IP

- **Severity / schedule:** Medium | frequency `PT30M` | query period `P7D` | disabled by default.
- **ATT&CK:** CredentialAccess; T1550 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [SigninLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs), [AADNonInteractiveUserSignInLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadnoninteractiveusersigninlogs), [AADServicePrincipalSignInLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadserviceprincipalsigninlogs), [AADManagedIdentitySignInLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadmanagedidentitysigninlogs), [ADFSSignInLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/adfssigninlogs).
- **Evidence and correlation confidence:** Exact token; IP mismatch heuristic.
- **Detection rationale:** Compare successful API caller IP with the authentication IP for exactly the same token.
- **Tuning / false positives / coverage:** Tune for trusted egress, proxy/NAT, on-behalf-of flows and mobile network changes.
- **Analyst investigation:** Inspect authentication and Graph IP reputation, token claims, and device context.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG02.json) · [Detection KQL](queries/MG02.kql) · [Full native authentication correlation KQL](correlations/MG02.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let Auth = union isfuzzy=true
    SigninLogs, AADNonInteractiveUserSignInLogs,
    AADServicePrincipalSignInLogs, AADManagedIdentitySignInLogs, ADFSSignInLogs
    | where TimeGenerated >= ago(7d)
    | extend TokenKey = tostring(column_ifexists("UniqueTokenIdentifier", ""))
    | where isnotempty(TokenKey)
    | project TokenKey, AuthTime=coalesce(todatetime(column_ifexists("CreatedDateTime",datetime(null))),TimeGenerated),
              AuthIP=tostring(column_ifexists("IPAddress", "")),
              AuthApp=tostring(column_ifexists("AppId", "")),
              AuthUA=tostring(column_ifexists("UserAgent", "")),
              AuthType=tostring(column_ifexists("Type", "")),
              AuthCountry=tostring(column_ifexists("Location", ""))
    | summarize arg_max(AuthTime, *) by TokenKey;
Success
| where isnotempty(SignInActivityId)
| join kind=inner Auth on $left.SignInActivityId == $right.TokenKey
| where TimeGenerated >= AuthTime - 5m
| where isnotempty(IPAddress) and isnotempty(AuthIP) and NormalizedIP != coalesce(tostring(parse_ipv6(AuthIP)),AuthIP)
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG02.kql).

<a id="mg03"></a>
#### MG03 — Same token observed in multiple countries

- **Severity / schedule:** High | frequency `PT30M` | query period `PT3H` | disabled by default.
- **ATT&CK:** CredentialAccess; T1550 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Exact token; geolocation heuristic.
- **Detection rationale:** IP-geolocate successful API calls and find distinct countries associated with one token; do not use the Graph serving-region field.
- **Tuning / false positives / coverage:** Validate geo-IP accuracy, corporate VPNs and regional proxies. Country mismatch is not physical impossible-travel proof.
- **Analyst investigation:** Compare issuance IP and countries, confirm whether VPN or travel explains the requests.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG03.json) · [Detection KQL](queries/MG03.kql) · [Full native authentication correlation KQL](correlations/MG03.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
Success
| where isnotempty(SignInActivityId) and isnotempty(IPAddress)
| extend Country=tostring(geo_info_from_ip_address(IPAddress).country)
| where isnotempty(Country)
| summarize Countries=make_set(Country,20), CountryCount=dcount(Country),
    IPs=make_set(IPAddress,50), arg_max(TimeGenerated, *) by AadTenantId, SignInActivityId, Bucket=bin(TimeGenerated,30m)
| where CountryCount >= 2
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG03.kql).

<a id="mg04"></a>
#### MG04 — Same session exhibits unusual client characteristics

- **Severity / schedule:** High | frequency `PT30M` | query period `PT3H` | disabled by default.
- **ATT&CK:** CredentialAccess; T1550 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Exact session; behavior heuristic.
- **Detection rationale:** Look for multiple nonempty user agents and IPs observed for one session inside a 30-minute bucket.
- **Tuning / false positives / coverage:** Known browser updates, mobile networks, Microsoft middle-tier services and application clients can generate legitimate changes.
- **Analyst investigation:** Pivot to noninteractive sign-ins by SessionId and compare device and authentication context.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG04.json) · [Detection KQL](queries/MG04.kql) · [Full native authentication correlation KQL](correlations/MG04.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
Success
| where isnotempty(SessionId) and isnotempty(IPAddress) and isnotempty(UserAgent)
| summarize IPs=make_set(NormalizedIP,50), Agents=make_set(UserAgent,30),
    IPCount=dcount(NormalizedIP), AgentCount=dcount(UserAgent), arg_max(TimeGenerated, *)
    by AadTenantId, SessionId, ActorKey, AppId, Bucket=bin(TimeGenerated,30m)
| where IPCount >= 2 and AgentCount >= 2
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG04.kql).

<a id="mg05"></a>
#### MG05 — Risky sign-in followed by Graph access

- **Severity / schedule:** High | frequency `PT30M` | query period `P7D` | disabled by default.
- **ATT&CK:** InitialAccess; T1078 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [SigninLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs), [AADNonInteractiveUserSignInLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadnoninteractiveusersigninlogs).
- **Evidence and correlation confidence:** Exact token; risk-labelled authentication.
- **Detection rationale:** Join medium/high-risk successful sign-ins to successful API access using exact token identifier.
- **Tuning / false positives / coverage:** Filter to high-impact paths or high risk for lower volume.
- **Analyst investigation:** Review risk event type, sign-in details and downstream workload reads.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG05.json) · [Detection KQL](queries/MG05.kql) · [Full native authentication correlation KQL](correlations/MG05.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let RiskAuth = union isfuzzy=true SigninLogs, AADNonInteractiveUserSignInLogs
| where TimeGenerated >= ago(7d) and ResultType == "0"
| where RiskLevelDuringSignIn in~ ("medium","high") and isnotempty(UniqueTokenIdentifier)
| project RiskToken=UniqueTokenIdentifier, RiskTime=TimeGenerated, RiskLevelDuringSignIn, UserPrincipalName
| summarize arg_max(RiskTime,*) by RiskToken;
Success
| where isnotempty(SignInActivityId)
| join kind=inner RiskAuth on $left.SignInActivityId == $right.RiskToken
| where TimeGenerated >= RiskTime - 5m
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG05.kql).

<a id="mg06"></a>
#### MG06 — Risky user accessing sensitive resources

- **Severity / schedule:** High | frequency `PT30M` | query period `P14D` | disabled by default.
- **ATT&CK:** Collection; T1114, T1213 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AADRiskyUsers](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadriskyusers).
- **Evidence and correlation confidence:** Identity match, not same transaction.
- **Detection rationale:** Use the latest identity protection snapshot and match active risk by Entra user object ID.
- **Tuning / false positives / coverage:** Ensure snapshots cover tenant users; prioritize high risk and sensitive workloads.
- **Analyst investigation:** Confirm risk remediation state and examine token/workload evidence.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG06.json) · [Detection KQL](queries/MG06.kql) · [Full native authentication correlation KQL](correlations/MG06.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let Risk = AADRiskyUsers
| where TimeGenerated >= ago(14d)
| extend RiskUpdate=coalesce(RiskLastUpdatedDateTime,TimeGenerated)
| summarize arg_max(RiskUpdate,*) by Id
| where coalesce(IsDeleted,false)==false
| where RiskState in~ ("atRisk","confirmedCompromised")
| project RiskUser=Id, RiskState, RiskLevel;
Success
| where IsSensitive and isnotempty(UserId)
| join kind=inner Risk on $left.UserId == $right.RiskUser
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG06.kql).

<a id="mg07"></a>
#### MG07 — New IP address for established actor and app

- **Severity / schedule:** Medium | frequency `PT30M` | query period `P14D` | disabled by default.
- **ATT&CK:** InitialAccess; T1078 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Behavioral / heuristic.
- **Detection rationale:** Compare successful IP addresses with a 14-day history excluding the current three-hour window; require a prior established actor/app.
- **Tuning / false positives / coverage:** Use trusted network/ASN history and extend baselines where possible.
- **Analyst investigation:** Compare sign-in IP and device; inspect actor/app business purpose.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG07.json) · [Detection KQL](queries/MG07.kql) · [Full native authentication correlation KQL](correlations/MG07.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let History = G(14d) | where Ok and TimeGenerated < ago(3h);
let Established = History | summarize ActiveDays=dcount(startofday(TimeGenerated)) by AadTenantId,ActorKey,AppId | where ActiveDays >= 3;
let Known = History | where isnotempty(IPAddress) | distinct AadTenantId,ActorKey,AppId,NormalizedIP;
Success
| where isnotempty(IPAddress)
| join kind=inner Established on AadTenantId,ActorKey,AppId
| join kind=leftanti Known on AadTenantId,ActorKey,AppId,NormalizedIP
| summarize arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId,IPAddress
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG07.kql).

<a id="mg08"></a>
#### MG08 — Unfamiliar device accessing sensitive resources

- **Severity / schedule:** Medium | frequency `PT30M` | query period `P14D` | disabled by default.
- **ATT&CK:** InitialAccess; T1078 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [DeviceInfo](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/deviceinfo).
- **Evidence and correlation confidence:** Device ID match; novelty heuristic.
- **Detection rationale:** Require a new Entra device for a previously seen actor/app and enrich using latest Defender device inventory.
- **Tuning / false positives / coverage:** New corporate devices and re-enrollment are expected; inventory lag can leave enrichment empty.
- **Analyst investigation:** Check ownership, management state and authentication context.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG08.json) · [Detection KQL](queries/MG08.kql) · [Full native authentication correlation KQL](correlations/MG08.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let Known = G(14d) | where TimeGenerated < ago(3h) and Ok and isnotempty(DeviceId)
| distinct AadTenantId, ActorKey, AppId, DeviceId;
let Existing = Known | distinct AadTenantId, ActorKey, AppId;
let Devices = DeviceInfo | where TimeGenerated >= ago(14d) and isnotempty(AadDeviceId)
| summarize arg_max(TimeGenerated,*) by AadDeviceId
| project EntraDevice=AadDeviceId, EndpointId=DeviceId, DeviceName, OnboardingStatus;
Success
| where IsSensitive and isnotempty(DeviceId)
| join kind=inner Existing on AadTenantId,ActorKey,AppId
| join kind=leftanti Known on AadTenantId,ActorKey,AppId,DeviceId
| join kind=leftouter Devices on $left.DeviceId == $right.EntraDevice
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG08.kql).

<a id="mg09"></a>
#### MG09 — Phishing click followed by Graph access

- **Severity / schedule:** High | frequency `PT30M` | query period `P14D` | disabled by default.
- **ATT&CK:** InitialAccess; T1566 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [IdentityInfo](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/identityinfo), [UrlClickEvents](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/urlclickevents).
- **Evidence and correlation confidence:** User-object/time correlation.
- **Detection rationale:** A user with a permitted phishing/malicious URL click performs sensitive Graph access within six hours; map UPN to object ID via IdentityInfo.
- **Tuning / false positives / coverage:** Exclude sanctioned simulations; consider precise click and sign-in risk.
- **Analyst investigation:** Inspect message, click verdict and token correlation; identify accessed workload.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG09.json) · [Detection KQL](queries/MG09.kql) · [Full native authentication correlation KQL](correlations/MG09.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let Identities = IdentityInfo
| where TimeGenerated >= ago(14d)
| where isnotempty(AccountObjectId)
| summarize arg_max(TimeGenerated, *) by AccountObjectId
| project IdentityId=tolower(AccountObjectId), UPN=tolower(AccountUPN),
          RolesAssigned=tostring(AssignedRoles), BlastRadius;
let Clicks = UrlClickEvents
| where TimeGenerated >= ago(1d)
| where ThreatTypes has_any ("Phish","Malware") and (ActionType =~ "ClickAllowed" or IsClickedThrough == true)
| project ClickTime=TimeGenerated, ClickUPN=tolower(AccountUpn), Url, NetworkMessageId
| where isnotempty(ClickUPN);
let UserClicks = Identities | join kind=inner Clicks on $left.UPN == $right.ClickUPN;
Success
| where IsSensitive and isnotempty(UserId)
| join kind=inner UserClicks on $left.UserId == $right.IdentityId
| where TimeGenerated between (ClickTime .. ClickTime + 6h)
| summarize arg_max(ClickTime,*) by RequestId
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG09.kql).

<a id="mg10"></a>
#### MG10 — Token theft alert followed by Graph access

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** CredentialAccess; T1528 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AlertInfo](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/alertinfo), [AlertEvidence](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/alertevidence).
- **Evidence and correlation confidence:** Entity and time correlation; not proof of same token.
- **Detection rationale:** Match impacted user in Defender token/session theft alerts to successful Graph calls within six hours of alert evidence time.
- **Tuning / false positives / coverage:** Alert title vocabulary varies; review tenant alert titles and evidence roles.
- **Analyst investigation:** Open original Defender alert and compare exact session/token where available.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG10.json) · [Detection KQL](queries/MG10.kql) · [Full native authentication correlation KQL](correlations/MG10.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let TokenAlerts = AlertInfo
| where TimeGenerated >= ago(1d)
| where Title has_any ("token","cookie","session") and (Title has_any ("theft","stolen","replay","hijack") or Title contains "adversary-in-the-middle")
| project AlertId, AlertTitle=Title, AlertTime=TimeGenerated;
let Impacted = AlertEvidence | where TimeGenerated >= ago(1d) and isnotempty(AccountObjectId) and EvidenceRole =~ "Impacted"
| project AlertId, AlertUser=AccountObjectId
| join kind=inner TokenAlerts on AlertId;
Success
| where isnotempty(UserId)
| join kind=inner Impacted on $left.UserId == $right.AlertUser
| where TimeGenerated between (AlertTime - 1h .. AlertTime + 6h)
| summarize arg_max(AlertTime,*) by RequestId
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG10.kql).

<a id="mg11"></a>
#### MG11 — Pre-revocation token accesses Graph after grace period

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Persistence; T1078 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs).
- **Evidence and correlation confidence:** User target + time + pre-change token issuance; grace-period heuristic.
- **Detection rationale:** Detect a successful Graph request using an access token issued before the latest recorded disable/revoke event, after a 60-minute grace period. Suppress if the latest observed state action is re-enable.
- **Tuning / false positives / coverage:** Account disabling and session revocation have different semantics; confirm token type, CAE support, revocation coverage and later account changes.
- **Analyst investigation:** Validate target account, revocation scope, Graph TokenIssuedAt, and legitimate policy changes.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG11.json) · [Detection KQL](queries/MG11.kql) · [Full native authentication correlation KQL](correlations/MG11.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let Changes = AuditLogs
| where TimeGenerated >= ago(1d)
| where Result =~ "success" or ResultType =~ "Success"
| mv-expand Target = TargetResources
| extend AuditUser=tostring(InitiatedBy.user.id),
         AuditSP=tostring(InitiatedBy.app.servicePrincipalId),
         AuditApp=tostring(InitiatedBy.app.appId),
         TargetId=tolower(tostring(Target.id)),
         TargetType=tostring(Target.type),
         TargetName=tostring(Target.displayName),
         Modified=tostring(Target.modifiedProperties), ChangedProperties=Target.modifiedProperties
| extend AuditActor=tolower(coalesce(AuditUser,AuditSP,AuditApp))
| project AuditTime=coalesce(ActivityDateTime,TimeGenerated), AuditId=Id, AuditActor,
          AuditUser, AuditSP, AuditApp, TargetId, TargetType,
          TargetName, Modified, ChangedProperties, Action=OperationName;
let StateEvents=Changes
| where TargetType =~ "User" and isnotempty(TargetId)
| mv-expand P=iff(coalesce(array_length(ChangedProperties),0)>0,ChangedProperties,dynamic([{}]))
| extend Prop=tostring(P.displayName), NewValue=tolower(tostring(parse_json(tostring(P.newValue))))
| extend StateAction=case(Action contains "Enable account" or (Prop =~ "AccountEnabled" and NewValue has "true"),"Enabled",
    Action contains "Disable account" or (Prop =~ "AccountEnabled" and NewValue has "false"),"Disabled",
    Action has "revoke","Revoked","Other")
| where StateAction != "Other"
| summarize arg_max(AuditTime,*) by TargetId,AuditId;
Success
| where isnotempty(UserId) and isnotnull(TokenIssuedAt)
| join kind=inner StateEvents on $left.UserId == $right.TargetId
| where AuditTime <= TimeGenerated
| summarize arg_max(AuditTime,*) by RequestId
| where StateAction in ("Disabled","Revoked") and TimeGenerated between (AuditTime+60m .. AuditTime+1d) and TokenIssuedAt < AuditTime
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG11.kql).

<a id="mg12"></a>
#### MG12 — New user-agent for established app

- **Severity / schedule:** Medium | frequency `PT30M` | query period `P14D` | disabled by default.
- **ATT&CK:** InitialAccess; T1078 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Behavioral / heuristic.
- **Detection rationale:** Find successful user-agent values not observed for the same actor/app in the prior 14 days; require three historical active days.
- **Tuning / false positives / coverage:** Normalize browser version drift or compare product families; maintenance updates are common.
- **Analyst investigation:** Compare application version, device, authentication and workload access.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG12.json) · [Detection KQL](queries/MG12.kql) · [Full native authentication correlation KQL](correlations/MG12.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let History=G(14d)|where Ok and TimeGenerated < ago(3h) and isnotempty(UserAgent);
let Established=History|summarize Days=dcount(startofday(TimeGenerated)) by AadTenantId,ActorKey,AppId|where Days>=3;
let Known=History|distinct AadTenantId,ActorKey,AppId,UserAgent;
Success
| where isnotempty(UserAgent)
| join kind=inner Established on AadTenantId,ActorKey,AppId
| join kind=leftanti Known on AadTenantId,ActorKey,AppId,UserAgent
| summarize arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId,UserAgent
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG12.kql).

### OAuth and workload identities

| ID | Candidate | Severity | Extra detection dependencies |
|---|---|---|---|
| [MG13](#mg13) | New OAuth consent followed by sensitive Graph access | High | AuditLogs |
| [MG14](#mg14) | New service principal accesses data | High | AuditLogs |
| [MG15](#mg15) | Admin consent followed by high-volume data access | High | AuditLogs |
| [MG16](#mg16) | New application secret used for Graph access | High | AuditLogs, AADServicePrincipalSignInLogs |
| [MG17](#mg17) | New application certificate used for Graph access | High | AuditLogs, AADServicePrincipalSignInLogs |
| [MG18](#mg18) | Service principal owner change followed by data access | High | AuditLogs |
| [MG19](#mg19) | Dormant application resumes activity | Medium | Graph only |
| [MG20](#mg20) | New high-impact permission claims for application | High | Graph only |
| [MG21](#mg21) | Risky service principal accessing protected data | High | AADRiskyServicePrincipals |
| [MG22](#mg22) | Unfamiliar app accesses priority mailbox | High | Watchlist:MGPriorityIdentities |
| [MG23](#mg23) | Application-only API call volume spike | Medium | Graph only |
| [MG24](#mg24) | Managed identity accesses a new Graph resource family | High | AADManagedIdentitySignInLogs |
| [MG25](#mg25) | Publisher-risk application accesses sensitive resources | High | Watchlist:MGPublisherRiskApps |
| [MG26](#mg26) | Authentication method change for an established app | High | Graph only |

<a id="mg13"></a>
#### MG13 — New OAuth consent followed by sensitive Graph access

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Persistence; T1098 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs).
- **Evidence and correlation confidence:** Client SP/time; fallback typed target needs validation.
- **Detection rationale:** Identify sensitive successful access by the client service principal explicitly resolved from the preceding consent or grant.
- **Tuning / false positives / coverage:** Verify GrantMatchMethod and actual granted client SP; TargetResources[1] is used only for typed grant fallback. Approved onboarding can trigger.
- **Analyst investigation:** Review target SP, initiating user, granted permissions and workload audit.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG13.json) · [Detection KQL](queries/MG13.kql) · [Full native authentication correlation KQL](correlations/MG13.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let GrantAudit = AuditLogs
| where TimeGenerated >= ago(1d) and (Result =~ "success" or ResultType =~ "Success")
| where OperationName in~ ("Consent to application","Add delegated permission grant","Add app role assignment to service principal","Add app role assignment to the service principal")
| extend GrantTime=coalesce(ActivityDateTime,TimeGenerated),
    GrantActor=tolower(coalesce(tostring(InitiatedBy.user.id),tostring(InitiatedBy.app.servicePrincipalId),tostring(InitiatedBy.app.appId))),
    GrantId=Id, GrantAction=OperationName,
    PositionOneId=iff(tostring(TargetResources[1].type) =~ "ServicePrincipal",tolower(tostring(TargetResources[1].id)),"")
| mv-expand T=TargetResources
| extend TId=tolower(tostring(T.id)), TType=tostring(T.type)
| mv-expand Prop=iff(coalesce(array_length(T.modifiedProperties),0)>0,T.modifiedProperties,dynamic([{}]))
| extend PropName=tostring(Prop.displayName), NewVal=tostring(parse_json(tostring(Prop.newValue))), OldVal=tostring(parse_json(tostring(Prop.oldValue)))
| summarize ExplicitSP=make_set_if(tolower(extract(@"(?i)([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})",1,NewVal)),PropName =~ "ServicePrincipal.ObjectID" and isnotempty(extract(@"(?i)([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})",1,NewVal)),20),
    DirectConsentSP=make_set_if(TId,GrantAction =~ "Consent to application" and TType =~ "ServicePrincipal" and isnotempty(TId),20),
    GrantPermissions=make_set_if(NewVal,PropName in~ ("AppRole.Value","DelegatedPermissionGrant.Scope","ConsentAction.Permissions") and isnotempty(NewVal),50),
    AdminFlag=countif(PropName contains "IsAdminConsent" and NewVal =~ "true"),
    AllPrincipals=countif((PropName contains "ConsentType" and NewVal =~ "AllPrincipals") or (PropName =~ "ConsentAction.Permissions" and NewVal contains "AllPrincipals")),
    arg_max(GrantTime,*) by GrantId, GrantAction, GrantActor, PositionOneId
| extend GrantMatchMethod=case(array_length(ExplicitSP)>0,"Explicit ServicePrincipal.ObjectID",
    array_length(DirectConsentSP)>0,"Direct consent target service principal",
    isnotempty(PositionOneId) and GrantAction !~ "Consent to application","TargetResources[1] typed SP - verify client","Unresolved")
| extend ClientSPs=case(array_length(ExplicitSP)>0,ExplicitSP,array_length(DirectConsentSP)>0,DirectConsentSP,
    GrantAction !~ "Consent to application" and isnotempty(PositionOneId),pack_array(PositionOneId),dynamic([]))
| mv-expand ClientSP=ClientSPs
| extend GrantClientId=tolower(tostring(ClientSP)), GrantPermissionText=strcat_array(GrantPermissions," "),
    GrantIsTenantWide=AdminFlag>0 or AllPrincipals>0 or GrantAction contains "app role"
| where isnotempty(GrantClientId)
| project GrantTime,GrantId,GrantActor,GrantAction,GrantClientId,GrantMatchMethod,GrantPermissionText,GrantIsTenantWide;
let EligibleGrants=GrantAudit | where true;
Success
| where (IsSensitive) and isnotempty(ServicePrincipalId)
| extend ClientSP=tolower(ServicePrincipalId)
| join kind=inner EligibleGrants on $left.ClientSP == $right.GrantClientId
| where TimeGenerated between (GrantTime .. GrantTime+1d)
| summarize arg_max(GrantTime,*) by RequestId
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG13.kql).

<a id="mg14"></a>
#### MG14 — New service principal accesses data

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Persistence; T1136 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs).
- **Evidence and correlation confidence:** Service principal identity/time.
- **Detection rationale:** Associate a successful service principal creation with later data requests by the same tenant-local object ID.
- **Tuning / false positives / coverage:** Exempt approved onboarding based on change ticket, not global app name.
- **Analyst investigation:** Inspect publisher/owner, consent and target data scopes.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG14.json) · [Detection KQL](queries/MG14.kql) · [Full native authentication correlation KQL](correlations/MG14.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let Changes = AuditLogs
| where TimeGenerated >= ago(1d)
| where Result =~ "success" or ResultType =~ "Success"
| mv-expand Target = TargetResources
| extend AuditUser=tostring(InitiatedBy.user.id),
         AuditSP=tostring(InitiatedBy.app.servicePrincipalId),
         AuditApp=tostring(InitiatedBy.app.appId),
         TargetId=tolower(tostring(Target.id)),
         TargetType=tostring(Target.type),
         TargetName=tostring(Target.displayName),
         Modified=tostring(Target.modifiedProperties), ChangedProperties=Target.modifiedProperties
| extend AuditActor=tolower(coalesce(AuditUser,AuditSP,AuditApp))
| project AuditTime=coalesce(ActivityDateTime,TimeGenerated), AuditId=Id, AuditActor,
          AuditUser, AuditSP, AuditApp, TargetId, TargetType,
          TargetName, Modified, ChangedProperties, Action=OperationName;
let Relevant = Changes | where Action =~ "Add service principal"  | where isnotempty(TargetId);
Success
| where (IsSensitive) and isnotempty(ServicePrincipalId)
| extend GraphTarget=tolower(ServicePrincipalId)
| join kind=inner Relevant on $left.GraphTarget == $right.TargetId
| where TimeGenerated between (AuditTime .. (AuditTime + 1440m))
| summarize arg_max(AuditTime, *) by RequestId
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG14.kql).

<a id="mg15"></a>
#### MG15 — Admin consent followed by high-volume data access

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Persistence, Collection; T1098, T1213 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs).
- **Evidence and correlation confidence:** Resolved client SP + parsed grant/time; admin scope inferred from explicit fields.
- **Detection rationale:** Match tenant-wide/admin grant or application-role assignment to client-SP sensitive access; require 100 distinct Graph requests.
- **Tuning / false positives / coverage:** Validate GrantPermissionText, consent scope and client SP. Tune 100 requests and exclude approved provisioning.
- **Analyst investigation:** Verify grant scope and onboarding purpose; inspect file/mail audit.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG15.json) · [Detection KQL](queries/MG15.kql) · [Full native authentication correlation KQL](correlations/MG15.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let GrantAudit = AuditLogs
| where TimeGenerated >= ago(1d) and (Result =~ "success" or ResultType =~ "Success")
| where OperationName in~ ("Consent to application","Add delegated permission grant","Add app role assignment to service principal","Add app role assignment to the service principal")
| extend GrantTime=coalesce(ActivityDateTime,TimeGenerated),
    GrantActor=tolower(coalesce(tostring(InitiatedBy.user.id),tostring(InitiatedBy.app.servicePrincipalId),tostring(InitiatedBy.app.appId))),
    GrantId=Id, GrantAction=OperationName,
    PositionOneId=iff(tostring(TargetResources[1].type) =~ "ServicePrincipal",tolower(tostring(TargetResources[1].id)),"")
| mv-expand T=TargetResources
| extend TId=tolower(tostring(T.id)), TType=tostring(T.type)
| mv-expand Prop=iff(coalesce(array_length(T.modifiedProperties),0)>0,T.modifiedProperties,dynamic([{}]))
| extend PropName=tostring(Prop.displayName), NewVal=tostring(parse_json(tostring(Prop.newValue))), OldVal=tostring(parse_json(tostring(Prop.oldValue)))
| summarize ExplicitSP=make_set_if(tolower(extract(@"(?i)([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})",1,NewVal)),PropName =~ "ServicePrincipal.ObjectID" and isnotempty(extract(@"(?i)([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})",1,NewVal)),20),
    DirectConsentSP=make_set_if(TId,GrantAction =~ "Consent to application" and TType =~ "ServicePrincipal" and isnotempty(TId),20),
    GrantPermissions=make_set_if(NewVal,PropName in~ ("AppRole.Value","DelegatedPermissionGrant.Scope","ConsentAction.Permissions") and isnotempty(NewVal),50),
    AdminFlag=countif(PropName contains "IsAdminConsent" and NewVal =~ "true"),
    AllPrincipals=countif((PropName contains "ConsentType" and NewVal =~ "AllPrincipals") or (PropName =~ "ConsentAction.Permissions" and NewVal contains "AllPrincipals")),
    arg_max(GrantTime,*) by GrantId, GrantAction, GrantActor, PositionOneId
| extend GrantMatchMethod=case(array_length(ExplicitSP)>0,"Explicit ServicePrincipal.ObjectID",
    array_length(DirectConsentSP)>0,"Direct consent target service principal",
    isnotempty(PositionOneId) and GrantAction !~ "Consent to application","TargetResources[1] typed SP - verify client","Unresolved")
| extend ClientSPs=case(array_length(ExplicitSP)>0,ExplicitSP,array_length(DirectConsentSP)>0,DirectConsentSP,
    GrantAction !~ "Consent to application" and isnotempty(PositionOneId),pack_array(PositionOneId),dynamic([]))
| mv-expand ClientSP=ClientSPs
| extend GrantClientId=tolower(tostring(ClientSP)), GrantPermissionText=strcat_array(GrantPermissions," "),
    GrantIsTenantWide=AdminFlag>0 or AllPrincipals>0 or GrantAction contains "app role"
| where isnotempty(GrantClientId)
| project GrantTime,GrantId,GrantActor,GrantAction,GrantClientId,GrantMatchMethod,GrantPermissionText,GrantIsTenantWide;
let EligibleGrants=GrantAudit | where GrantIsTenantWide;
Success
| where (IsSensitive) and isnotempty(ServicePrincipalId)
| extend ClientSP=tolower(ServicePrincipalId)
| join kind=inner EligibleGrants on $left.ClientSP == $right.GrantClientId
| where TimeGenerated between (GrantTime .. GrantTime+1d)
| summarize arg_max(GrantTime,*) by RequestId
| summarize Requests=dcount(RequestId), Bytes=sum(ResponseSizeBytes),arg_max(TimeGenerated,*) by AadTenantId,ServicePrincipalId,AppId,GrantId
| where Requests>=100
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG15.kql).

<a id="mg16"></a>
#### MG16 — New application secret used for Graph access

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Persistence; T1098 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs), [AADServicePrincipalSignInLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadserviceprincipalsigninlogs).
- **Evidence and correlation confidence:** Exact key and token where populated.
- **Detection rationale:** Extract new credential key GUIDs from successful Entra audit changes with password/secret markers; match the sign-in credential key, then exact Graph token.
- **Tuning / false positives / coverage:** Check actual modifiedProperties format; password rotations are expected. Marker is tenant-schema dependent.
- **Analyst investigation:** Compare key ID with change ticket, token, and workload operations.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG16.json) · [Detection KQL](queries/MG16.kql) · [Full native authentication correlation KQL](correlations/MG16.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let CredentialChanges = AuditLogs
| where TimeGenerated >= ago(1d) and (Result =~ "success" or ResultType =~ "Success")
| where OperationName has_any ("credential","credentials","secrets","certificate","certificates") or OperationName in~ ("Update application","Update service principal")
| mv-expand T=TargetResources
| mv-expand M=T.modifiedProperties
| extend NewValue=tostring(M.newValue), OldValue=tostring(M.oldValue), PropertyName=tostring(M.displayName)
| where PropertyName has_any ("KeyDescription","PasswordCredentials","KeyCredentials") or PropertyName contains "credential"
| where NewValue contains "Password"
| extend Keys=extract_all(@"(?i)([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})", NewValue)
| mv-expand K=Keys
| extend CredKey=tolower(tostring(K))
| where isnotempty(CredKey) and OldValue !contains CredKey
| project ChangeTime=TimeGenerated, ChangeId=Id, CredentialType="Password", CredKey;
let TokenCreds = AADServicePrincipalSignInLogs
| where TimeGenerated >= ago(1d) and isnotempty(UniqueTokenIdentifier) and isnotempty(ServicePrincipalCredentialKeyId)
| where ResultType in~ ("0","Success")
| project AuthToken=UniqueTokenIdentifier, CredKey=tolower(ServicePrincipalCredentialKeyId), AuthTime=TimeGenerated, ServicePrincipalName
| join kind=inner CredentialChanges on CredKey
| where AuthTime between (ChangeTime .. ChangeTime + 1d);
Success
| where isnotempty(SignInActivityId)
| join kind=inner TokenCreds on $left.SignInActivityId == $right.AuthToken
| where TimeGenerated >= AuthTime - 5m
| summarize arg_max(ChangeTime,*) by RequestId
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG16.kql).

<a id="mg17"></a>
#### MG17 — New application certificate used for Graph access

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Persistence; T1098 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs), [AADServicePrincipalSignInLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadserviceprincipalsigninlogs).
- **Evidence and correlation confidence:** Exact key and token where populated.
- **Detection rationale:** Match newly added certificate key GUIDs in Entra audit changes to workload sign-in key ID and Graph token.
- **Tuning / false positives / coverage:** Some audit records use Certificate or X509Certificate markers; inspect sample logs and adapt; exclude approved rotations.
- **Analyst investigation:** Validate certificate thumbprint, key ID, owner and token activity.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG17.json) · [Detection KQL](queries/MG17.kql) · [Full native authentication correlation KQL](correlations/MG17.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let CredentialChanges = AuditLogs
| where TimeGenerated >= ago(1d) and (Result =~ "success" or ResultType =~ "Success")
| where OperationName has_any ("credential","credentials","secrets","certificate","certificates") or OperationName in~ ("Update application","Update service principal")
| mv-expand T=TargetResources
| mv-expand M=T.modifiedProperties
| extend NewValue=tostring(M.newValue), OldValue=tostring(M.oldValue), PropertyName=tostring(M.displayName)
| where PropertyName has_any ("KeyDescription","PasswordCredentials","KeyCredentials") or PropertyName contains "credential"
| where NewValue contains "AsymmetricX509Cert"
| extend Keys=extract_all(@"(?i)([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})", NewValue)
| mv-expand K=Keys
| extend CredKey=tolower(tostring(K))
| where isnotempty(CredKey) and OldValue !contains CredKey
| project ChangeTime=TimeGenerated, ChangeId=Id, CredentialType="AsymmetricX509Cert", CredKey;
let TokenCreds = AADServicePrincipalSignInLogs
| where TimeGenerated >= ago(1d) and isnotempty(UniqueTokenIdentifier) and isnotempty(ServicePrincipalCredentialKeyId)
| where ResultType in~ ("0","Success")
| project AuthToken=UniqueTokenIdentifier, CredKey=tolower(ServicePrincipalCredentialKeyId), AuthTime=TimeGenerated, ServicePrincipalName
| join kind=inner CredentialChanges on CredKey
| where AuthTime between (ChangeTime .. ChangeTime + 1d);
Success
| where isnotempty(SignInActivityId)
| join kind=inner TokenCreds on $left.SignInActivityId == $right.AuthToken
| where TimeGenerated >= AuthTime - 5m
| summarize arg_max(ChangeTime,*) by RequestId
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG17.kql).

<a id="mg18"></a>
#### MG18 — Service principal owner change followed by data access

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Persistence; T1098 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs).
- **Evidence and correlation confidence:** Target identity/time.
- **Detection rationale:** Look for owner changes on a calling service principal followed by successful sensitive Graph operations.
- **Tuning / false positives / coverage:** This matches SP object IDs only; owner changes targeting application object GUID require an app-object-to-SP inventory mapping.
- **Analyst investigation:** Verify actor, added owner and changes in app behavior.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG18.json) · [Detection KQL](queries/MG18.kql) · [Full native authentication correlation KQL](correlations/MG18.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let Changes = AuditLogs
| where TimeGenerated >= ago(1d)
| where Result =~ "success" or ResultType =~ "Success"
| mv-expand Target = TargetResources
| extend AuditUser=tostring(InitiatedBy.user.id),
         AuditSP=tostring(InitiatedBy.app.servicePrincipalId),
         AuditApp=tostring(InitiatedBy.app.appId),
         TargetId=tolower(tostring(Target.id)),
         TargetType=tostring(Target.type),
         TargetName=tostring(Target.displayName),
         Modified=tostring(Target.modifiedProperties), ChangedProperties=Target.modifiedProperties
| extend AuditActor=tolower(coalesce(AuditUser,AuditSP,AuditApp))
| project AuditTime=coalesce(ActivityDateTime,TimeGenerated), AuditId=Id, AuditActor,
          AuditUser, AuditSP, AuditApp, TargetId, TargetType,
          TargetName, Modified, ChangedProperties, Action=OperationName;
let Relevant = Changes | where Action has "owner" and Action has_any ("Add","Update","Remove")  | where isnotempty(TargetId);
Success
| where (IsSensitive) and isnotempty(ServicePrincipalId)
| extend GraphTarget=tolower(ServicePrincipalId)
| join kind=inner Relevant on $left.GraphTarget == $right.TargetId
| where TimeGenerated between (AuditTime .. (AuditTime + 1440m))
| summarize arg_max(AuditTime, *) by RequestId
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG18.kql).

<a id="mg19"></a>
#### MG19 — Dormant application resumes activity

- **Severity / schedule:** Medium | frequency `PT30M` | query period `P14D` | disabled by default.
- **ATT&CK:** Persistence; T1078 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Behavioral / heuristic.
- **Detection rationale:** Require app seen in days 8–14, absent in days 1–7 (excluding latest 3h), now making successful requests.
- **Tuning / false positives / coverage:** Monthly/seasonal jobs may be normal; extend retention outside scheduled rule for longer baselines.
- **Analyst investigation:** Inspect inventory and last approved use; review permissions and accessed endpoints.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG19.json) · [Detection KQL](queries/MG19.kql) · [Full native authentication correlation KQL](correlations/MG19.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let Older=G(14d)|where Ok and TimeGenerated < ago(7d)|distinct AadTenantId, AppId;
let RecentHistory=G(7d)|where Ok and TimeGenerated < ago(3h)|distinct AadTenantId,AppId;
Success
| where isnotempty(AppId)
| join kind=inner Older on AadTenantId,AppId
| join kind=leftanti RecentHistory on AadTenantId,AppId
| summarize arg_max(TimeGenerated,*) by AadTenantId,AppId
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG19.kql).

<a id="mg20"></a>
#### MG20 — New high-impact permission claims for application

- **Severity / schedule:** High | frequency `PT30M` | query period `P14D` | disabled by default.
- **ATT&CK:** PrivilegeEscalation; T1098 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Behavioral / heuristic.
- **Detection rationale:** Split token roles and scopes, compare individual high-impact claims with historical app claims, require app history.
- **Tuning / false positives / coverage:** Check role/scope serialization in your tenant; grant visibility may differ from token claims.
- **Analyst investigation:** Compare permission grant audits and confirm actual permission use; claim presence alone does not prove endpoint required it.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG20.json) · [Detection KQL](queries/MG20.kql) · [Full native authentication correlation KQL](correlations/MG20.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let KnownApps=G(14d)|where Ok and TimeGenerated < ago(3h)|distinct AadTenantId,AppId;
let Perms=(window:timespan){G(window)|where Ok|extend AllClaims=extract_all(@"([A-Za-z0-9]+(?:[._-][A-Za-z0-9]+)+)",strcat(Roles," ",Scopes))|mv-expand Claim=AllClaims|extend Permission=tolower(tostring(Claim))|where isnotempty(Permission)};
let Known=Perms(14d)|where TimeGenerated < ago(3h)|distinct AadTenantId,AppId,Permission;
Perms(3h)
| where Permission in ("directory.readwrite.all","approleassignment.readwrite.all","application.readwrite.all","rolemanagement.readwrite.directory","policy.readwrite.conditionalaccess","mail.readwrite","files.readwrite.all","userauthenticationmethod.readwrite.all")
| join kind=inner KnownApps on AadTenantId,AppId
| join kind=leftanti Known on AadTenantId,AppId,Permission
| summarize arg_max(TimeGenerated,*) by AadTenantId,AppId,Permission
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG20.kql).

<a id="mg21"></a>
#### MG21 — Risky service principal accessing protected data

- **Severity / schedule:** High | frequency `PT30M` | query period `P14D` | disabled by default.
- **ATT&CK:** Collection; T1078 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AADRiskyServicePrincipals](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadriskyserviceprincipals).
- **Evidence and correlation confidence:** SP identity match.
- **Detection rationale:** Match latest Entra workload risk state by service principal object ID and successful sensitive API access.
- **Tuning / false positives / coverage:** Risk snapshots and licensing must be available; prioritize confirmed compromise.
- **Analyst investigation:** Review workload risk detection, credentials, owners and access scope.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG21.json) · [Detection KQL](queries/MG21.kql) · [Full native authentication correlation KQL](correlations/MG21.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let RiskSP=AADRiskyServicePrincipals|where TimeGenerated >= ago(14d)
| extend RiskUpdate=coalesce(RiskLastUpdatedDateTime,TimeGenerated)
| summarize arg_max(RiskUpdate,*) by Id
| where RiskState in~ ("atRisk","confirmedCompromised")
| project RiskId=Id, RiskState,RiskLevel,DisplayName;
Success
| where IsSensitive and isnotempty(ServicePrincipalId)
| join kind=inner RiskSP on $left.ServicePrincipalId == $right.RiskId
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG21.kql).

<a id="mg22"></a>
#### MG22 — Unfamiliar app accesses priority mailbox

- **Severity / schedule:** High | frequency `PT30M` | query period `P14D` | disabled by default.
- **ATT&CK:** Collection; T1114 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), `Watchlist:MGPriorityIdentities`.
- **Evidence and correlation confidence:** Watchlist identity/novelty heuristic.
- **Detection rationale:** Match target mailbox GUID/UPN to the priority identity watchlist; detect app that had not accessed that target in prior 14 days.
- **Tuning / false positives / coverage:** Seed both object ID and normalized UPN aliases for each mailbox; this misses aliases and opaque targets. Exempt approved new integrations.
- **Analyst investigation:** Verify target identity, app consent and MailItemsAccessed records.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG22.json) · [Detection KQL](queries/MG22.kql) · [Full native authentication correlation KQL](correlations/MG22.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let Priority=_GetWatchlist("MGPriorityIdentities") | project WatchKey=tolower(tostring(SearchKey)) | where isnotempty(WatchKey) and WatchKey!="00000000-0000-0000-0000-000000000000" | distinct WatchKey;
let Known=G(14d)|where Ok and TimeGenerated < ago(3h) and RequestMethod =~ "GET" and IsMail and (Path contains "/messages" or Path contains "/mailfolders")
| extend MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
| distinct AadTenantId,AppId,MailboxKey;
Success
| where RequestMethod =~ "GET" and IsMail and (Path contains "/messages" or Path contains "/mailfolders")
| extend MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
| join kind=inner Priority on $left.MailboxKey == $right.WatchKey
| join kind=leftanti Known on AadTenantId,AppId,MailboxKey
| summarize arg_max(TimeGenerated,*) by AadTenantId,AppId,MailboxKey
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG22.kql).

<a id="mg23"></a>
#### MG23 — Application-only API call volume spike

- **Severity / schedule:** Medium | frequency `PT30M` | query period `P14D` | disabled by default.
- **ATT&CK:** Collection; T1213 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Behavioral / heuristic.
- **Detection rationale:** Compare current three-hour appetite of app-context requests against prior active three-hour buckets; exclude delegated context.
- **Tuning / false positives / coverage:** Compare same business hours, workload and scheduled jobs; absence of UserId is a context heuristic.
- **Analyst investigation:** Use service principal sign-in logs and roles to validate identity type, then inspect endpoints.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG23.json) · [Detection KQL](queries/MG23.kql) · [Full native authentication correlation KQL](correlations/MG23.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let History=G(14d)|where Ok and isempty(UserId) and isnotempty(ServicePrincipalId) and TimeGenerated < bin(ago(3h),3h) and TimeGenerated >= bin(ago(14d),3h)+3h
| summarize N=dcount(RequestId) by AadTenantId,ServicePrincipalId,AppId,Bucket=bin(TimeGenerated,3h)
| summarize Avg=avg(N),Buckets=count() by AadTenantId,ServicePrincipalId,AppId|where Buckets>=5;
Success
| where isempty(UserId) and isnotempty(ServicePrincipalId)
| summarize Requests=dcount(RequestId), arg_max(TimeGenerated,*) by AadTenantId,ServicePrincipalId,AppId
| join kind=inner History on AadTenantId,ServicePrincipalId,AppId
| where Requests >= 100 and Requests >= 5*Avg
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG23.kql).

<a id="mg24"></a>
#### MG24 — Managed identity accesses a new Graph resource family

- **Severity / schedule:** High | frequency `PT30M` | query period `P14D` | disabled by default.
- **ATT&CK:** Discovery; T1078 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AADManagedIdentitySignInLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadmanagedidentitysigninlogs).
- **Evidence and correlation confidence:** Exact token plus novelty.
- **Detection rationale:** Match managed identity token issuance, then detect new API root family compared with prior history for the same service principal.
- **Tuning / false positives / coverage:** Exclude newly approved workloads; resource family is coarse and does not distinguish subresource.
- **Analyst investigation:** Inspect managed identity origin and workload assignment.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG24.json) · [Detection KQL](queries/MG24.kql) · [Full native authentication correlation KQL](correlations/MG24.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let MI=AADManagedIdentitySignInLogs|where TimeGenerated >= ago(7d)
| where isnotempty(UniqueTokenIdentifier) and ResultType in~ ("0","Success")
| project MIKey=UniqueTokenIdentifier, MITime=TimeGenerated
| summarize arg_max(MITime,*) by MIKey;
let Seen=G(14d)|where Ok and TimeGenerated < ago(3h) and isnotempty(ServicePrincipalId)
| distinct AadTenantId,ServicePrincipalId,Family;
let Known=Seen|distinct AadTenantId,ServicePrincipalId;
Success
| where isnotempty(SignInActivityId) and isnotempty(Family) and isnotempty(ServicePrincipalId)
| join kind=inner MI on $left.SignInActivityId == $right.MIKey
| where TimeGenerated >= MITime-5m
| join kind=inner Known on AadTenantId,ServicePrincipalId
| join kind=leftanti Seen on AadTenantId,ServicePrincipalId,Family
| summarize arg_max(TimeGenerated,*) by AadTenantId,ServicePrincipalId,Family
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG24.kql).

<a id="mg25"></a>
#### MG25 — Publisher-risk application accesses sensitive resources

- **Severity / schedule:** High | frequency `PT30M` | query period `PT3H` | disabled by default.
- **ATT&CK:** Collection; T1213 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), `Watchlist:MGPublisherRiskApps`.
- **Evidence and correlation confidence:** Tenant-maintained app inventory + app ID match; validate publisher.
- **Detection rationale:** Correlate sensitive Graph API access with an explicitly maintained inventory of unverified or otherwise risky publisher app IDs. Unknown inventory is not the same as unverified publisher.
- **Tuning / false positives / coverage:** Populate from reviewed Entra or Defender App governance inventory and refresh it. Missing app inventory does not establish risk. For direct OAuthAppInfo hunting see the Defender appendix.
- **Analyst investigation:** Verify publisher in Entra, consent and actual resource access.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG25.json) · [Detection KQL](queries/MG25.kql) · [Full native authentication correlation KQL](correlations/MG25.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let PublisherRisk=_GetWatchlist("MGPublisherRiskApps")
| extend InventoryApp=tolower(tostring(SearchKey))
| where isnotempty(InventoryApp) and InventoryApp!="00000000-0000-0000-0000-000000000000"
| distinct InventoryApp;
Success
| where IsSensitive
| extend InventoryApp=tolower(AppId)
| join kind=inner PublisherRisk on InventoryApp
| summarize arg_max(TimeGenerated,*) by AadTenantId,AppId,ActorKey
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG25.kql).

<a id="mg26"></a>
#### MG26 — Authentication method change for an established app

- **Severity / schedule:** High | frequency `PT30M` | query period `P14D` | disabled by default.
- **ATT&CK:** CredentialAccess; T1078 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Behavioral / heuristic.
- **Detection rationale:** Compare current Graph ClientAuthMethod against historical observed methods for the same app/service principal; enrich investigation with exact sign-in token.
- **Tuning / false positives / coverage:** 0/public, 1/secret, 2/certificate per schema; verify nulls and sanctioned changes.
- **Analyst investigation:** Compare credential key and recent rotation events in sign-in/audit logs.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG26.json) · [Detection KQL](queries/MG26.kql) · [Full native authentication correlation KQL](correlations/MG26.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let Old=G(14d)|where Ok and TimeGenerated < ago(3h) and isnotempty(ServicePrincipalId)
| distinct AadTenantId,AppId,ServicePrincipalId,ClientAuthMethod;
let Known=Old|distinct AadTenantId,AppId,ServicePrincipalId;
Success
| where isnotempty(ServicePrincipalId) and isnotnull(ClientAuthMethod)
| join kind=inner Known on AadTenantId,AppId,ServicePrincipalId
| join kind=leftanti Old on AadTenantId,AppId,ServicePrincipalId,ClientAuthMethod
| summarize arg_max(TimeGenerated,*) by AadTenantId,AppId,ServicePrincipalId,ClientAuthMethod
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG26.kql).

### Reconnaissance

| ID | Candidate | Severity | Extra detection dependencies |
|---|---|---|---|
| [MG27](#mg27) | Mass user enumeration | Medium | Graph only |
| [MG28](#mg28) | Mass group enumeration | Medium | Graph only |
| [MG29](#mg29) | Directory role enumeration | Medium | Graph only |
| [MG30](#mg30) | Application registration discovery | Medium | Graph only |
| [MG31](#mg31) | Service principal discovery | Medium | Graph only |
| [MG32](#mg32) | OAuth grant enumeration | Medium | Graph only |
| [MG33](#mg33) | Application role assignment enumeration | Medium | Graph only |
| [MG34](#mg34) | Conditional Access policy discovery | Medium | Graph only |
| [MG35](#mg35) | Managed or directory device enumeration | Medium | Graph only |
| [MG36](#mg36) | Authentication method discovery across users | High | Graph only |
| [MG37](#mg37) | Security incident or alert discovery | High | Graph only |
| [MG38](#mg38) | Multiple directory resource families enumerated | High | Graph only |

<a id="mg27"></a>
#### MG27 — Mass user enumeration

- **Severity / schedule:** Medium | frequency `PT30M` | query period `PT3H` | disabled by default.
- **ATT&CK:** Discovery; T1087 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Behavioral / heuristic.
- **Detection rationale:** Count distinct request IDs for successful GET operations in the specified resource family within 30 minutes; threshold 80.
- **Tuning / false positives / coverage:** Users/identity inventory and sync tools may query frequently.
- **Analyst investigation:** Review endpoint diversity, query parameters, caller permission and authentication context.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG27.json) · [Detection KQL](queries/MG27.kql) · [Full native authentication correlation KQL](correlations/MG27.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
Success
| where RequestMethod =~ "GET" and (Family == "users" and Path matches regex @"^/users(/[^/]+(/(memberof|transitivememberof|manager|directreports|ownedobjects))?)?/?$")
| summarize Requests=dcount(RequestId), arg_max(TimeGenerated, *) by AadTenantId, ActorKey, AppId, Bucket=bin(TimeGenerated, 30m)
| where Requests >= 80
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG27.kql).

<a id="mg28"></a>
#### MG28 — Mass group enumeration

- **Severity / schedule:** Medium | frequency `PT30M` | query period `PT3H` | disabled by default.
- **ATT&CK:** Discovery; T1069 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Behavioral / heuristic.
- **Detection rationale:** Count distinct request IDs for successful GET operations in the specified resource family within 30 minutes; threshold 60.
- **Tuning / false positives / coverage:** Group provisioning and membership sync often generate this pattern.
- **Analyst investigation:** Review group types, privileged group targets and sign-in context.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG28.json) · [Detection KQL](queries/MG28.kql) · [Full native authentication correlation KQL](correlations/MG28.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
Success
| where RequestMethod =~ "GET" and (Family == "groups" and Path matches regex @"^/groups(/[^/]+(/(members|transitivemembers|owners|memberof|transitivememberof))?)?/?$")
| summarize Requests=dcount(RequestId), arg_max(TimeGenerated, *) by AadTenantId, ActorKey, AppId, Bucket=bin(TimeGenerated, 30m)
| where Requests >= 60
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG28.kql).

<a id="mg29"></a>
#### MG29 — Directory role enumeration

- **Severity / schedule:** Medium | frequency `PT30M` | query period `PT3H` | disabled by default.
- **ATT&CK:** Discovery; T1069 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Behavioral / heuristic.
- **Detection rationale:** Count distinct request IDs for successful GET operations in the specified resource family within 30 minutes; threshold 30.
- **Tuning / false positives / coverage:** Privileged access reviews and governance jobs may be normal.
- **Analyst investigation:** Check role discovery by new or unexpected app; investigate subsequent privileged changes.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG29.json) · [Detection KQL](queries/MG29.kql) · [Full native authentication correlation KQL](correlations/MG29.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
Success
| where RequestMethod =~ "GET" and (Family in ("directoryroles","rolemanagement"))
| summarize Requests=dcount(RequestId), arg_max(TimeGenerated, *) by AadTenantId, ActorKey, AppId, Bucket=bin(TimeGenerated, 30m)
| where Requests >= 30
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG29.kql).

<a id="mg30"></a>
#### MG30 — Application registration discovery

- **Severity / schedule:** Medium | frequency `PT30M` | query period `PT3H` | disabled by default.
- **ATT&CK:** Discovery; T1526 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Behavioral / heuristic.
- **Detection rationale:** Count distinct request IDs for successful GET operations in the specified resource family within 30 minutes; threshold 50.
- **Tuning / false positives / coverage:** Application inventory and registration review tools may be expected.
- **Analyst investigation:** Review app ownership and whether credential or permission changes follow.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG30.json) · [Detection KQL](queries/MG30.kql) · [Full native authentication correlation KQL](correlations/MG30.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
Success
| where RequestMethod =~ "GET" and (Family == "applications")
| summarize Requests=dcount(RequestId), arg_max(TimeGenerated, *) by AadTenantId, ActorKey, AppId, Bucket=bin(TimeGenerated, 30m)
| where Requests >= 50
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG30.kql).

<a id="mg31"></a>
#### MG31 — Service principal discovery

- **Severity / schedule:** Medium | frequency `PT30M` | query period `PT3H` | disabled by default.
- **ATT&CK:** Discovery; T1526 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Behavioral / heuristic.
- **Detection rationale:** Count distinct request IDs for successful GET operations in the specified resource family within 30 minutes; threshold 50.
- **Tuning / false positives / coverage:** Inventory and Cloud Security Posture Management can be noisy.
- **Analyst investigation:** Identify target service principals and subsequent credential changes.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG31.json) · [Detection KQL](queries/MG31.kql) · [Full native authentication correlation KQL](correlations/MG31.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
Success
| where RequestMethod =~ "GET" and (Family == "serviceprincipals" and Path !contains "/approleassignments")
| summarize Requests=dcount(RequestId), arg_max(TimeGenerated, *) by AadTenantId, ActorKey, AppId, Bucket=bin(TimeGenerated, 30m)
| where Requests >= 50
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG31.kql).

<a id="mg32"></a>
#### MG32 — OAuth grant enumeration

- **Severity / schedule:** Medium | frequency `PT30M` | query period `PT3H` | disabled by default.
- **ATT&CK:** Discovery; T1526 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Behavioral / heuristic.
- **Detection rationale:** Count distinct request IDs for successful GET operations in the specified resource family within 30 minutes; threshold 25.
- **Tuning / false positives / coverage:** Consent review automation may enumerate grants.
- **Analyst investigation:** Review app identity and whether new grant operations follow.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG32.json) · [Detection KQL](queries/MG32.kql) · [Full native authentication correlation KQL](correlations/MG32.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
Success
| where RequestMethod =~ "GET" and (Family == "oauth2permissiongrants")
| summarize Requests=dcount(RequestId), arg_max(TimeGenerated, *) by AadTenantId, ActorKey, AppId, Bucket=bin(TimeGenerated, 30m)
| where Requests >= 25
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG32.kql).

<a id="mg33"></a>
#### MG33 — Application role assignment enumeration

- **Severity / schedule:** Medium | frequency `PT30M` | query period `PT3H` | disabled by default.
- **ATT&CK:** Discovery; T1069 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Behavioral / heuristic.
- **Detection rationale:** Count distinct request IDs for successful GET operations in the specified resource family within 30 minutes; threshold 25.
- **Tuning / false positives / coverage:** Access reviews and permission inventory jobs may legitimately enumerate role bindings.
- **Analyst investigation:** Inspect targeted client/resource identities and actor permissions.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG33.json) · [Detection KQL](queries/MG33.kql) · [Full native authentication correlation KQL](correlations/MG33.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
Success
| where RequestMethod =~ "GET" and (Path matches regex @"(^|/)approleassign(edto|ments)(/|$)")
| summarize Requests=dcount(RequestId), arg_max(TimeGenerated, *) by AadTenantId, ActorKey, AppId, Bucket=bin(TimeGenerated, 30m)
| where Requests >= 25
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG33.kql).

<a id="mg34"></a>
#### MG34 — Conditional Access policy discovery

- **Severity / schedule:** Medium | frequency `PT30M` | query period `PT3H` | disabled by default.
- **ATT&CK:** Discovery; T1087 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Behavioral / heuristic.
- **Detection rationale:** Count distinct request IDs for successful GET operations in the specified resource family within 30 minutes; threshold 20.
- **Tuning / false positives / coverage:** Security posture scanners and admins may inspect policies.
- **Analyst investigation:** Determine whether policy reads precede changes or risky access.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG34.json) · [Detection KQL](queries/MG34.kql) · [Full native authentication correlation KQL](correlations/MG34.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
Success
| where RequestMethod =~ "GET" and (Path startswith "/identity/conditionalaccess")
| summarize Requests=dcount(RequestId), arg_max(TimeGenerated, *) by AadTenantId, ActorKey, AppId, Bucket=bin(TimeGenerated, 30m)
| where Requests >= 20
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG34.kql).

<a id="mg35"></a>
#### MG35 — Managed or directory device enumeration

- **Severity / schedule:** Medium | frequency `PT30M` | query period `PT3H` | disabled by default.
- **ATT&CK:** Discovery; T1018 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Behavioral / heuristic.
- **Detection rationale:** Count distinct request IDs for successful GET operations in the specified resource family within 30 minutes; threshold 70.
- **Tuning / false positives / coverage:** Device inventory or Intune management tools may be noisy.
- **Analyst investigation:** Verify caller and compare managed device/device inventory.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG35.json) · [Detection KQL](queries/MG35.kql) · [Full native authentication correlation KQL](correlations/MG35.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
Success
| where RequestMethod =~ "GET" and (Family in ("devices","devicemanagement"))
| summarize Requests=dcount(RequestId), arg_max(TimeGenerated, *) by AadTenantId, ActorKey, AppId, Bucket=bin(TimeGenerated, 30m)
| where Requests >= 70
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG35.kql).

<a id="mg36"></a>
#### MG36 — Authentication method discovery across users

- **Severity / schedule:** High | frequency `PT30M` | query period `PT3H` | disabled by default.
- **ATT&CK:** Discovery; T1087 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Behavioral / heuristic.
- **Detection rationale:** Count distinct target user identifiers for successful GET operations in the specified resource family within 30 minutes; threshold 10.
- **Tuning / false positives / coverage:** Helpdesk and authentication method reporting may be authorized.
- **Analyst investigation:** Review distinct target users, privileged accounts and subsequent MFA changes.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG36.json) · [Detection KQL](queries/MG36.kql) · [Full native authentication correlation KQL](correlations/MG36.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
Success
| where RequestMethod =~ "GET" and (Path matches regex @"^/users/[^/]+/authentication(/|$)")
| summarize TargetUsers=dcount(TargetUser), arg_max(TimeGenerated, *) by AadTenantId, ActorKey, AppId, Bucket=bin(TimeGenerated, 30m)
| where TargetUsers >= 10
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG36.kql).

<a id="mg37"></a>
#### MG37 — Security incident or alert discovery

- **Severity / schedule:** High | frequency `PT30M` | query period `P14D` | disabled by default.
- **ATT&CK:** Discovery; T1518 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Resource family and historical novelty.
- **Detection rationale:** Detect at least 20 alert/incident enumeration calls in 30 minutes by an actor/app pair not previously observed reading security APIs during the 14-day baseline.
- **Tuning / false positives / coverage:** SIEM/SOAR and security tools often read these endpoints.
- **Analyst investigation:** Check authorized security app inventory, actor and subsequent incident updates.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG37.json) · [Detection KQL](queries/MG37.kql) · [Full native authentication correlation KQL](correlations/MG37.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let KnownSecurityReaders=G(14d)
| where Ok and TimeGenerated<ago(3h) and RequestMethod =~ "GET" and Family=="security"
| distinct AadTenantId,ActorKey,AppId;
Success
| where RequestMethod =~ "GET" and Family=="security" and Path matches regex @"(/incidents|/alerts|/alerts_v2)(/|$)"
| join kind=leftanti KnownSecurityReaders on AadTenantId,ActorKey,AppId
| summarize Requests=dcount(RequestId),arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId,Bucket=bin(TimeGenerated,30m)
| where Requests>=20
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG37.kql).

<a id="mg38"></a>
#### MG38 — Multiple directory resource families enumerated

- **Severity / schedule:** High | frequency `PT30M` | query period `PT3H` | disabled by default.
- **ATT&CK:** Discovery; T1087, T1069, T1526 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Behavioral / heuristic.
- **Detection rationale:** Detect five or more directory resource families read by the same app/actor in 30 minutes with at least 50 requests.
- **Tuning / false positives / coverage:** Authorized tenant inventory and compliance tools may touch all directory families.
- **Analyst investigation:** Inspect client, token context and whether privileged writes follow.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG38.json) · [Detection KQL](queries/MG38.kql) · [Full native authentication correlation KQL](correlations/MG38.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
Success
| where RequestMethod =~ "GET" and Family in ("users","groups","directoryroles","rolemanagement","applications","serviceprincipals","oauth2permissiongrants","devices","identity")
| summarize Families=make_set(Family,20), FamilyCount=dcount(Family), Requests=dcount(RequestId), arg_max(TimeGenerated,*)
 by AadTenantId,ActorKey,AppId,Bucket=bin(TimeGenerated,30m)
| where FamilyCount >= 5 and Requests >= 50
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG38.kql).

### Privilege escalation and persistence

| ID | Candidate | Severity | Extra detection dependencies |
|---|---|---|---|
| [MG39](#mg39) | Privileged directory role assignment | High | AuditLogs |
| [MG40](#mg40) | Privileged role-assignable group membership change | High | AuditLogs, Watchlist:MGPrivilegedGroups |
| [MG41](#mg41) | Unexpected PIM eligibility or activation | High | AuditLogs |
| [MG42](#mg42) | High-impact app permission grant | High | AuditLogs |
| [MG43](#mg43) | Unexpected user account creation | High | AuditLogs |
| [MG44](#mg44) | Guest invitation followed by sensitive resource access | High | AuditLogs |
| [MG45](#mg45) | Unexpected user password or credential reset | High | AuditLogs |
| [MG46](#mg46) | MFA method registration for priority identity | High | AuditLogs, Watchlist:MGPriorityIdentities |
| [MG47](#mg47) | Authentication method removed or replaced | High | AuditLogs |
| [MG48](#mg48) | Re-enabled user performs Graph access | High | AuditLogs |
| [MG49](#mg49) | Federated identity credential changed | High | AuditLogs |
| [MG50](#mg50) | Application redirect or federation settings changed | High | AuditLogs |

<a id="mg39"></a>
#### MG39 — Privileged directory role assignment

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** PrivilegeEscalation; T1098 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs).
- **Evidence and correlation confidence:** Actor or target identity/time; verify request and audit object.
- **Detection rationale:** Directory role change by a Graph actor, audit action within 30 minutes.
- **Tuning / false positives / coverage:** Validate exact role ID and target principal; exclude approved PIM assignments.
- **Analyst investigation:** Inspect target role, actor privilege, PIM request and access after assignment.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG39.json) · [Detection KQL](queries/MG39.kql) · [Full native authentication correlation KQL](correlations/MG39.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let Changes = AuditLogs
| where TimeGenerated >= ago(1d)
| where Result =~ "success" or ResultType =~ "Success"
| mv-expand Target = TargetResources
| extend AuditUser=tostring(InitiatedBy.user.id),
         AuditSP=tostring(InitiatedBy.app.servicePrincipalId),
         AuditApp=tostring(InitiatedBy.app.appId),
         TargetId=tolower(tostring(Target.id)),
         TargetType=tostring(Target.type),
         TargetName=tostring(Target.displayName),
         Modified=tostring(Target.modifiedProperties), ChangedProperties=Target.modifiedProperties
| extend AuditActor=tolower(coalesce(AuditUser,AuditSP,AuditApp))
| project AuditTime=coalesce(ActivityDateTime,TimeGenerated), AuditId=Id, AuditActor,
          AuditUser, AuditSP, AuditApp, TargetId, TargetType,
          TargetName, Modified, ChangedProperties, Action=OperationName;
let Relevant = Changes | where Action has "role" and Action has_any ("Add","Assign") ;
Success
| where IsWrite and (Path startswith "/directoryroles" or Path startswith "/rolemanagement/directory")
| extend GraphActor=tolower(coalesce(UserId,ServicePrincipalId,AppId))
| join kind=inner Relevant on $left.GraphActor == $right.AuditActor
| where abs(datetime_diff("minute", TimeGenerated, AuditTime)) <= 30
| summarize arg_min(AuditTime, *) by RequestId
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG39.kql).

<a id="mg40"></a>
#### MG40 — Privileged role-assignable group membership change

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** PrivilegeEscalation; T1098 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs), `Watchlist:MGPrivilegedGroups`.
- **Evidence and correlation confidence:** Actor, group target and time.
- **Detection rationale:** Correlate Graph group membership writes with a successful membership audit event for a configured privileged group.
- **Tuning / false positives / coverage:** Maintain role-assignable group object IDs; ensure audit target group is recorded.
- **Analyst investigation:** Verify group role assignments, membership delta and change authorization.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG40.json) · [Detection KQL](queries/MG40.kql) · [Full native authentication correlation KQL](correlations/MG40.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let Changes = AuditLogs
| where TimeGenerated >= ago(1d)
| where Result =~ "success" or ResultType =~ "Success"
| mv-expand Target = TargetResources
| extend AuditUser=tostring(InitiatedBy.user.id),
         AuditSP=tostring(InitiatedBy.app.servicePrincipalId),
         AuditApp=tostring(InitiatedBy.app.appId),
         TargetId=tolower(tostring(Target.id)),
         TargetType=tostring(Target.type),
         TargetName=tostring(Target.displayName),
         Modified=tostring(Target.modifiedProperties), ChangedProperties=Target.modifiedProperties
| extend AuditActor=tolower(coalesce(AuditUser,AuditSP,AuditApp))
| project AuditTime=coalesce(ActivityDateTime,TimeGenerated), AuditId=Id, AuditActor,
          AuditUser, AuditSP, AuditApp, TargetId, TargetType,
          TargetName, Modified, ChangedProperties, Action=OperationName;
let PriorityGroups=_GetWatchlist("MGPrivilegedGroups") | project WatchKey=tolower(tostring(SearchKey)) | where isnotempty(WatchKey) and WatchKey!="00000000-0000-0000-0000-000000000000" | distinct WatchKey;
let Relevant=Changes|where Action has_any ("member","membership") and Action has_any ("add","update","remove")
| join kind=inner PriorityGroups on $left.TargetId == $right.WatchKey;
Success
| where IsWrite and Path matches regex @"^/groups/[^/]+/members(/|$)"
| extend GroupId=extract(@"^/groups/([^/]+)",1,Path), GraphActor=tolower(coalesce(UserId,ServicePrincipalId,AppId))
| join kind=inner Relevant on $left.GroupId == $right.TargetId
| where isnotempty(GraphActor) and GraphActor == AuditActor and abs(datetime_diff("minute",TimeGenerated,AuditTime)) <= 30
| summarize arg_max(AuditTime,*) by RequestId
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG40.kql).

<a id="mg41"></a>
#### MG41 — Unexpected PIM eligibility or activation

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** PrivilegeEscalation; T1098 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs).
- **Evidence and correlation confidence:** Actor or target identity/time; verify request and audit object.
- **Detection rationale:** Identify PIM role request and audit eligibility or activation operation by actor.
- **Tuning / false positives / coverage:** Approved PIM workflows and emergency access are expected.
- **Analyst investigation:** Check approval, justification, role scope and subsequent API activity.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG41.json) · [Detection KQL](queries/MG41.kql) · [Full native authentication correlation KQL](correlations/MG41.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let Changes = AuditLogs
| where TimeGenerated >= ago(1d)
| where Result =~ "success" or ResultType =~ "Success"
| mv-expand Target = TargetResources
| extend AuditUser=tostring(InitiatedBy.user.id),
         AuditSP=tostring(InitiatedBy.app.servicePrincipalId),
         AuditApp=tostring(InitiatedBy.app.appId),
         TargetId=tolower(tostring(Target.id)),
         TargetType=tostring(Target.type),
         TargetName=tostring(Target.displayName),
         Modified=tostring(Target.modifiedProperties), ChangedProperties=Target.modifiedProperties
| extend AuditActor=tolower(coalesce(AuditUser,AuditSP,AuditApp))
| project AuditTime=coalesce(ActivityDateTime,TimeGenerated), AuditId=Id, AuditActor,
          AuditUser, AuditSP, AuditApp, TargetId, TargetType,
          TargetName, Modified, ChangedProperties, Action=OperationName;
let Relevant = Changes | where Action has_any ("eligible","eligibility","activation","activate","PIM") and Action has "role" ;
Success
| where IsWrite and (Path startswith "/directoryroles" or Path startswith "/rolemanagement/directory")
| extend GraphActor=tolower(coalesce(UserId,ServicePrincipalId,AppId))
| join kind=inner Relevant on $left.GraphActor == $right.AuditActor
| where abs(datetime_diff("minute", TimeGenerated, AuditTime)) <= 30
| summarize arg_min(AuditTime, *) by RequestId
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG41.kql).

<a id="mg42"></a>
#### MG42 — High-impact app permission grant

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** PrivilegeEscalation; T1098 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs).
- **Evidence and correlation confidence:** Actor/time plus parsed permission value; validate exact grant target.
- **Detection rationale:** Detect a Graph grant mutation plus successful audit by the same actor containing an explicit high-impact permission value. No unconditional role-assignment branch.
- **Tuning / false positives / coverage:** The maintained permission list is illustrative, not exhaustive. Grant records without resolvable names/client target are not captured; resolve IDs and audit directly.
- **Analyst investigation:** Confirm permission scope and target service principal; inspect subsequent use.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG42.json) · [Detection KQL](queries/MG42.kql) · [Full native authentication correlation KQL](correlations/MG42.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let GrantAudit = AuditLogs
| where TimeGenerated >= ago(1d) and (Result =~ "success" or ResultType =~ "Success")
| where OperationName in~ ("Consent to application","Add delegated permission grant","Add app role assignment to service principal","Add app role assignment to the service principal")
| extend GrantTime=coalesce(ActivityDateTime,TimeGenerated),
    GrantActor=tolower(coalesce(tostring(InitiatedBy.user.id),tostring(InitiatedBy.app.servicePrincipalId),tostring(InitiatedBy.app.appId))),
    GrantId=Id, GrantAction=OperationName,
    PositionOneId=iff(tostring(TargetResources[1].type) =~ "ServicePrincipal",tolower(tostring(TargetResources[1].id)),"")
| mv-expand T=TargetResources
| extend TId=tolower(tostring(T.id)), TType=tostring(T.type)
| mv-expand Prop=iff(coalesce(array_length(T.modifiedProperties),0)>0,T.modifiedProperties,dynamic([{}]))
| extend PropName=tostring(Prop.displayName), NewVal=tostring(parse_json(tostring(Prop.newValue))), OldVal=tostring(parse_json(tostring(Prop.oldValue)))
| summarize ExplicitSP=make_set_if(tolower(extract(@"(?i)([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})",1,NewVal)),PropName =~ "ServicePrincipal.ObjectID" and isnotempty(extract(@"(?i)([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})",1,NewVal)),20),
    DirectConsentSP=make_set_if(TId,GrantAction =~ "Consent to application" and TType =~ "ServicePrincipal" and isnotempty(TId),20),
    GrantPermissions=make_set_if(NewVal,PropName in~ ("AppRole.Value","DelegatedPermissionGrant.Scope","ConsentAction.Permissions") and isnotempty(NewVal),50),
    AdminFlag=countif(PropName contains "IsAdminConsent" and NewVal =~ "true"),
    AllPrincipals=countif((PropName contains "ConsentType" and NewVal =~ "AllPrincipals") or (PropName =~ "ConsentAction.Permissions" and NewVal contains "AllPrincipals")),
    arg_max(GrantTime,*) by GrantId, GrantAction, GrantActor, PositionOneId
| extend GrantMatchMethod=case(array_length(ExplicitSP)>0,"Explicit ServicePrincipal.ObjectID",
    array_length(DirectConsentSP)>0,"Direct consent target service principal",
    isnotempty(PositionOneId) and GrantAction !~ "Consent to application","TargetResources[1] typed SP - verify client","Unresolved")
| extend ClientSPs=case(array_length(ExplicitSP)>0,ExplicitSP,array_length(DirectConsentSP)>0,DirectConsentSP,
    GrantAction !~ "Consent to application" and isnotempty(PositionOneId),pack_array(PositionOneId),dynamic([]))
| mv-expand ClientSP=ClientSPs
| extend GrantClientId=tolower(tostring(ClientSP)), GrantPermissionText=strcat_array(GrantPermissions," "),
    GrantIsTenantWide=AdminFlag>0 or AllPrincipals>0 or GrantAction contains "app role"
| where isnotempty(GrantClientId)
| project GrantTime,GrantId,GrantActor,GrantAction,GrantClientId,GrantMatchMethod,GrantPermissionText,GrantIsTenantWide;
let HighImpact=GrantAudit
| where GrantPermissionText matches regex @"(?i)(^|[^a-z0-9.])(RoleManagement\.ReadWrite\.Directory|Directory\.ReadWrite\.All|AppRoleAssignment\.ReadWrite\.All|Application\.ReadWrite\.All|Policy\.ReadWrite\.ConditionalAccess|Policy\.ReadWrite\.AuthenticationMethod|UserAuthenticationMethod\.ReadWrite\.All|Mail\.ReadWrite|Mail\.Read|Mail\.Send|Files\.ReadWrite\.All|Files\.Read\.All|Sites\.FullControl\.All|Sites\.ReadWrite\.All|Chat\.Read\.All|ChannelMessage\.Read\.All|Group\.ReadWrite\.All)([^a-z0-9.]|$)";
Success
| where IsWrite and (Path contains "/approleassignments" or Path contains "/approleassignedto" or Family=="oauth2permissiongrants")
| join kind=inner HighImpact on $left.ActorKey==$right.GrantActor
| where abs(datetime_diff("minute",TimeGenerated,GrantTime))<=30
| summarize arg_max(GrantTime,*) by RequestId
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG42.kql).

<a id="mg43"></a>
#### MG43 — Unexpected user account creation

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Persistence; T1136 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs).
- **Evidence and correlation confidence:** Actor or target identity/time; verify request and audit object.
- **Detection rationale:** Confirm a Graph user creation request with a nearby audit event by the same actor.
- **Tuning / false positives / coverage:** Allow approved identity lifecycle/provisioning jobs (with ticket and owner).
- **Analyst investigation:** Verify new user, source IP, license, role and sign-in history.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG43.json) · [Detection KQL](queries/MG43.kql) · [Full native authentication correlation KQL](correlations/MG43.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let Changes = AuditLogs
| where TimeGenerated >= ago(1d)
| where Result =~ "success" or ResultType =~ "Success"
| mv-expand Target = TargetResources
| extend AuditUser=tostring(InitiatedBy.user.id),
         AuditSP=tostring(InitiatedBy.app.servicePrincipalId),
         AuditApp=tostring(InitiatedBy.app.appId),
         TargetId=tolower(tostring(Target.id)),
         TargetType=tostring(Target.type),
         TargetName=tostring(Target.displayName),
         Modified=tostring(Target.modifiedProperties), ChangedProperties=Target.modifiedProperties
| extend AuditActor=tolower(coalesce(AuditUser,AuditSP,AuditApp))
| project AuditTime=coalesce(ActivityDateTime,TimeGenerated), AuditId=Id, AuditActor,
          AuditUser, AuditSP, AuditApp, TargetId, TargetType,
          TargetName, Modified, ChangedProperties, Action=OperationName;
let Relevant = Changes | where Action in~ ("Add user","Create User") ;
Success
| where RequestMethod =~ "POST" and Path in ("/users","/users/")
| extend GraphActor=tolower(coalesce(UserId,ServicePrincipalId,AppId))
| join kind=inner Relevant on $left.GraphActor == $right.AuditActor
| where abs(datetime_diff("minute", TimeGenerated, AuditTime)) <= 30
| summarize arg_min(AuditTime, *) by RequestId
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG43.kql).

<a id="mg44"></a>
#### MG44 — Guest invitation followed by sensitive resource access

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** InitialAccess; T1078 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs).
- **Evidence and correlation confidence:** Actor or target identity/time; verify request and audit object.
- **Detection rationale:** Correlate guest invitation target to subsequent successful sensitive access by that user in 24 hours.
- **Tuning / false positives / coverage:** Guest invitations and collaboration are expected; use guest target and resource sensitivity.
- **Analyst investigation:** Verify inviter, external tenant, guest membership and consent.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG44.json) · [Detection KQL](queries/MG44.kql) · [Full native authentication correlation KQL](correlations/MG44.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let Changes = AuditLogs
| where TimeGenerated >= ago(1d)
| where Result =~ "success" or ResultType =~ "Success"
| mv-expand Target = TargetResources
| extend AuditUser=tostring(InitiatedBy.user.id),
         AuditSP=tostring(InitiatedBy.app.servicePrincipalId),
         AuditApp=tostring(InitiatedBy.app.appId),
         TargetId=tolower(tostring(Target.id)),
         TargetType=tostring(Target.type),
         TargetName=tostring(Target.displayName),
         Modified=tostring(Target.modifiedProperties), ChangedProperties=Target.modifiedProperties
| extend AuditActor=tolower(coalesce(AuditUser,AuditSP,AuditApp))
| project AuditTime=coalesce(ActivityDateTime,TimeGenerated), AuditId=Id, AuditActor,
          AuditUser, AuditSP, AuditApp, TargetId, TargetType,
          TargetName, Modified, ChangedProperties, Action=OperationName;
let Relevant = Changes | where Action in~ ("Invite external user","Invite user","Redeem external user invite") | where TargetType =~ "User" | where isnotempty(TargetId);
Success
| where IsSensitive
| extend GraphTarget=tolower(UserId)
| join kind=inner Relevant on $left.GraphTarget == $right.TargetId
| where TimeGenerated between (AuditTime .. (AuditTime + 1440m))
| summarize arg_max(AuditTime, *) by RequestId
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG44.kql).

<a id="mg45"></a>
#### MG45 — Unexpected user password or credential reset

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Persistence; T1098 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs).
- **Evidence and correlation confidence:** Actor or target identity/time; verify request and audit object.
- **Detection rationale:** Detect Graph user write/reset with a nearby password audit operation by the same actor.
- **Tuning / false positives / coverage:** Self-service password reset and helpdesk activities may be routine.
- **Analyst investigation:** Confirm target account, requestor ticket and subsequent sign-in.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG45.json) · [Detection KQL](queries/MG45.kql) · [Full native authentication correlation KQL](correlations/MG45.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let Changes = AuditLogs
| where TimeGenerated >= ago(1d)
| where Result =~ "success" or ResultType =~ "Success"
| mv-expand Target = TargetResources
| extend AuditUser=tostring(InitiatedBy.user.id),
         AuditSP=tostring(InitiatedBy.app.servicePrincipalId),
         AuditApp=tostring(InitiatedBy.app.appId),
         TargetId=tolower(tostring(Target.id)),
         TargetType=tostring(Target.type),
         TargetName=tostring(Target.displayName),
         Modified=tostring(Target.modifiedProperties), ChangedProperties=Target.modifiedProperties
| extend AuditActor=tolower(coalesce(AuditUser,AuditSP,AuditApp))
| project AuditTime=coalesce(ActivityDateTime,TimeGenerated), AuditId=Id, AuditActor,
          AuditUser, AuditSP, AuditApp, TargetId, TargetType,
          TargetName, Modified, ChangedProperties, Action=OperationName;
let Relevant = Changes | where Action has "password" and Action has_any ("reset","change","update") ;
Success
| where IsWrite and (Path contains "/resetpassword" or Path matches regex @"^/users/[^/]+/?$")
| extend GraphActor=tolower(coalesce(UserId,ServicePrincipalId,AppId))
| join kind=inner Relevant on $left.GraphActor == $right.AuditActor
| where abs(datetime_diff("minute", TimeGenerated, AuditTime)) <= 30
| summarize arg_min(AuditTime, *) by RequestId
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG45.kql).

<a id="mg46"></a>
#### MG46 — MFA method registration for priority identity

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Persistence; T1098 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs), `Watchlist:MGPriorityIdentities`.
- **Evidence and correlation confidence:** Actor or target identity/time; verify request and audit object.
- **Detection rationale:** Correlate authentication-method write by actor with audit target on priority identity watchlist.
- **Tuning / false positives / coverage:** Seed priority identity IDs; distinguish normal enrollment and admin-assisted registration.
- **Analyst investigation:** Validate registered method, actor, target and approval.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG46.json) · [Detection KQL](queries/MG46.kql) · [Full native authentication correlation KQL](correlations/MG46.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let Changes = AuditLogs
| where TimeGenerated >= ago(1d)
| where Result =~ "success" or ResultType =~ "Success"
| mv-expand Target = TargetResources
| extend AuditUser=tostring(InitiatedBy.user.id),
         AuditSP=tostring(InitiatedBy.app.servicePrincipalId),
         AuditApp=tostring(InitiatedBy.app.appId),
         TargetId=tolower(tostring(Target.id)),
         TargetType=tostring(Target.type),
         TargetName=tostring(Target.displayName),
         Modified=tostring(Target.modifiedProperties), ChangedProperties=Target.modifiedProperties
| extend AuditActor=tolower(coalesce(AuditUser,AuditSP,AuditApp))
| project AuditTime=coalesce(ActivityDateTime,TimeGenerated), AuditId=Id, AuditActor,
          AuditUser, AuditSP, AuditApp, TargetId, TargetType,
          TargetName, Modified, ChangedProperties, Action=OperationName;
let Relevant = Changes | where Action has_any ("register","add","update") and Action has_any ("authentication","security info","method") | join kind=inner (_GetWatchlist("MGPriorityIdentities") | project WatchKey=tolower(tostring(SearchKey)) | where isnotempty(WatchKey) and WatchKey!="00000000-0000-0000-0000-000000000000" | distinct WatchKey) on $left.TargetId == $right.WatchKey;
Success
| where IsWrite and (Path matches regex @"^/(users/[^/]+|me)/authentication(/|$)")
| extend GraphActor=tolower(coalesce(UserId,ServicePrincipalId,AppId))
| join kind=inner Relevant on $left.GraphActor == $right.AuditActor
| where abs(datetime_diff("minute", TimeGenerated, AuditTime)) <= 30
| summarize arg_min(AuditTime, *) by RequestId
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG46.kql).

<a id="mg47"></a>
#### MG47 — Authentication method removed or replaced

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Persistence; T1556 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs).
- **Evidence and correlation confidence:** Actor or target identity/time; verify request and audit object.
- **Detection rationale:** Correlate Graph authentication-method changes with a nearby successful audit event by actor.
- **Tuning / false positives / coverage:** Legitimate method migrations and helpdesk interventions may be common.
- **Analyst investigation:** Inspect old/new authentication method and confirm change was expected.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG47.json) · [Detection KQL](queries/MG47.kql) · [Full native authentication correlation KQL](correlations/MG47.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let Changes = AuditLogs
| where TimeGenerated >= ago(1d)
| where Result =~ "success" or ResultType =~ "Success"
| mv-expand Target = TargetResources
| extend AuditUser=tostring(InitiatedBy.user.id),
         AuditSP=tostring(InitiatedBy.app.servicePrincipalId),
         AuditApp=tostring(InitiatedBy.app.appId),
         TargetId=tolower(tostring(Target.id)),
         TargetType=tostring(Target.type),
         TargetName=tostring(Target.displayName),
         Modified=tostring(Target.modifiedProperties), ChangedProperties=Target.modifiedProperties
| extend AuditActor=tolower(coalesce(AuditUser,AuditSP,AuditApp))
| project AuditTime=coalesce(ActivityDateTime,TimeGenerated), AuditId=Id, AuditActor,
          AuditUser, AuditSP, AuditApp, TargetId, TargetType,
          TargetName, Modified, ChangedProperties, Action=OperationName;
let Relevant = Changes | where Action has_any ("delete","remove","update","change") and Action has_any ("authentication","security info","method") ;
Success
| where IsWrite and (Path matches regex @"^/(users/[^/]+|me)/authentication(/|$)")
| extend GraphActor=tolower(coalesce(UserId,ServicePrincipalId,AppId))
| join kind=inner Relevant on $left.GraphActor == $right.AuditActor
| where abs(datetime_diff("minute", TimeGenerated, AuditTime)) <= 30
| summarize arg_min(AuditTime, *) by RequestId
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG47.kql).

<a id="mg48"></a>
#### MG48 — Re-enabled user performs Graph access

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Persistence; T1098 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs).
- **Evidence and correlation confidence:** User target, latest state, token issuance/time.
- **Detection rationale:** Detect access with a newly issued token after latest recorded re-enable event, rather than matching an old token or a superseded account state.
- **Tuning / false positives / coverage:** Check modifiedProperties old/new Boolean; automated reactivations are expected.
- **Analyst investigation:** Confirm identity lifecycle ticket, disablement reason and new authentication.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG48.json) · [Detection KQL](queries/MG48.kql) · [Full native authentication correlation KQL](correlations/MG48.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let Changes = AuditLogs
| where TimeGenerated >= ago(1d)
| where Result =~ "success" or ResultType =~ "Success"
| mv-expand Target = TargetResources
| extend AuditUser=tostring(InitiatedBy.user.id),
         AuditSP=tostring(InitiatedBy.app.servicePrincipalId),
         AuditApp=tostring(InitiatedBy.app.appId),
         TargetId=tolower(tostring(Target.id)),
         TargetType=tostring(Target.type),
         TargetName=tostring(Target.displayName),
         Modified=tostring(Target.modifiedProperties), ChangedProperties=Target.modifiedProperties
| extend AuditActor=tolower(coalesce(AuditUser,AuditSP,AuditApp))
| project AuditTime=coalesce(ActivityDateTime,TimeGenerated), AuditId=Id, AuditActor,
          AuditUser, AuditSP, AuditApp, TargetId, TargetType,
          TargetName, Modified, ChangedProperties, Action=OperationName;
let StateEvents=Changes
| where TargetType =~ "User" and isnotempty(TargetId)
| mv-expand P=iff(coalesce(array_length(ChangedProperties),0)>0,ChangedProperties,dynamic([{}]))
| extend Prop=tostring(P.displayName), NewValue=tolower(tostring(parse_json(tostring(P.newValue))))
| extend StateAction=case(Action contains "Enable account" or (Prop =~ "AccountEnabled" and NewValue has "true"),"Enabled",
    Action contains "Disable account" or (Prop =~ "AccountEnabled" and NewValue has "false"),"Disabled",
    Action has "revoke","Revoked","Other")
| where StateAction != "Other"
| summarize arg_max(AuditTime,*) by TargetId,AuditId;
Success
| where isnotempty(UserId) and isnotnull(TokenIssuedAt)
| join kind=inner StateEvents on $left.UserId==$right.TargetId
| where AuditTime <= TimeGenerated
| summarize arg_max(AuditTime,*) by RequestId
| where StateAction=="Enabled" and TimeGenerated between (AuditTime .. AuditTime+1d) and TokenIssuedAt >= AuditTime
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG48.kql).

<a id="mg49"></a>
#### MG49 — Federated identity credential changed

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Persistence; T1098 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs).
- **Evidence and correlation confidence:** Actor or target identity/time; verify request and audit object.
- **Detection rationale:** Detect Graph federated credential write with adjacent directory audit actor change.
- **Tuning / false positives / coverage:** Approved workload federation onboarding, deployment and rotation may be normal.
- **Analyst investigation:** Inspect target app, issuer/subject/audience and authorized pipeline.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG49.json) · [Detection KQL](queries/MG49.kql) · [Full native authentication correlation KQL](correlations/MG49.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let Changes = AuditLogs
| where TimeGenerated >= ago(1d)
| where Result =~ "success" or ResultType =~ "Success"
| mv-expand Target = TargetResources
| extend AuditUser=tostring(InitiatedBy.user.id),
         AuditSP=tostring(InitiatedBy.app.servicePrincipalId),
         AuditApp=tostring(InitiatedBy.app.appId),
         TargetId=tolower(tostring(Target.id)),
         TargetType=tostring(Target.type),
         TargetName=tostring(Target.displayName),
         Modified=tostring(Target.modifiedProperties), ChangedProperties=Target.modifiedProperties
| extend AuditActor=tolower(coalesce(AuditUser,AuditSP,AuditApp))
| project AuditTime=coalesce(ActivityDateTime,TimeGenerated), AuditId=Id, AuditActor,
          AuditUser, AuditSP, AuditApp, TargetId, TargetType,
          TargetName, Modified, ChangedProperties, Action=OperationName;
let Relevant = Changes | where Action has_any ("federated","federation","credential","credentials") or Action =~ "Update application" ;
Success
| where IsWrite and Path contains "/federatedidentitycredentials"
| extend GraphActor=tolower(coalesce(UserId,ServicePrincipalId,AppId))
| join kind=inner Relevant on $left.GraphActor == $right.AuditActor
| where abs(datetime_diff("minute", TimeGenerated, AuditTime)) <= 30
| summarize arg_min(AuditTime, *) by RequestId
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG49.kql).

<a id="mg50"></a>
#### MG50 — Application redirect or federation settings changed

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Persistence; T1556 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs).
- **Evidence and correlation confidence:** Actor or target identity/time; verify request and audit object.
- **Detection rationale:** Graph write correlated with audit property names for redirect URIs or federation settings.
- **Tuning / false positives / coverage:** Require actual changed values; expected app registration updates may be frequent.
- **Analyst investigation:** Inspect old/new redirect locations or federation settings and verify ownership.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG50.json) · [Detection KQL](queries/MG50.kql) · [Full native authentication correlation KQL](correlations/MG50.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let Changes = AuditLogs
| where TimeGenerated >= ago(1d)
| where Result =~ "success" or ResultType =~ "Success"
| mv-expand Target = TargetResources
| extend AuditUser=tostring(InitiatedBy.user.id),
         AuditSP=tostring(InitiatedBy.app.servicePrincipalId),
         AuditApp=tostring(InitiatedBy.app.appId),
         TargetId=tolower(tostring(Target.id)),
         TargetType=tostring(Target.type),
         TargetName=tostring(Target.displayName),
         Modified=tostring(Target.modifiedProperties), ChangedProperties=Target.modifiedProperties
| extend AuditActor=tolower(coalesce(AuditUser,AuditSP,AuditApp))
| project AuditTime=coalesce(ActivityDateTime,TimeGenerated), AuditId=Id, AuditActor,
          AuditUser, AuditSP, AuditApp, TargetId, TargetType,
          TargetName, Modified, ChangedProperties, Action=OperationName;
let Relevant = Changes | where Action has "application" or Action has "federation" | where Modified has_any ("ReplyUrls","RedirectUris","Federation","IssuerUri","PassiveLogOnUri");
Success
| where IsWrite and (Family=="applications" or Path contains "/federationconfiguration")
| extend GraphActor=tolower(coalesce(UserId,ServicePrincipalId,AppId))
| join kind=inner Relevant on $left.GraphActor == $right.AuditActor
| where abs(datetime_diff("minute", TimeGenerated, AuditTime)) <= 30
| summarize arg_min(AuditTime, *) by RequestId
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG50.kql).

### Exchange Online

| ID | Candidate | Severity | Extra detection dependencies |
|---|---|---|---|
| [MG51](#mg51) | Mass mailbox reading | High | OfficeActivity |
| [MG52](#mg52) | One app accesses multiple mailboxes | High | OfficeActivity |
| [MG53](#mg53) | Unusual mailbox search activity | High | OfficeActivity |
| [MG54](#mg54) | High-volume mailbox attachment retrieval | High | OfficeActivity |
| [MG55](#mg55) | Unexpected inbox rule creation or modification | High | OfficeActivity |
| [MG56](#mg56) | Mailbox forwarding behavior | High | OfficeActivity |
| [MG57](#mg57) | Mass email sending with outgoing email evidence | High | IdentityInfo, EmailEvents |
| [MG58](#mg58) | Suspicious OAuth consent followed by sending email | High | AuditLogs, OfficeActivity |
| [MG59](#mg59) | Mass message deletion or movement | High | OfficeActivity |
| [MG60](#mg60) | Mailbox settings changed unexpectedly | High | OfficeActivity |
| [MG61](#mg61) | Priority mailbox access with native workload evidence | High | OfficeActivity, Watchlist:MGPriorityIdentities |
| [MG62](#mg62) | Contact or calendar data collection | Medium | OfficeActivity |

<a id="mg51"></a>
#### MG51 — Mass mailbox reading

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Collection; T1114 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [OfficeActivity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity).
- **Evidence and correlation confidence:** Graph request signal; exact token workload enrichment when present.
- **Detection rationale:** Detect 100 successful Exchange mailbox Graph read requests by actor/app per hour; optionally enrich with mail audit.
- **Tuning / false positives / coverage:** Email clients and archive integrations can create high volumes; tune by app and mailbox.
- **Analyst investigation:** Confirm audit owner, access type, and count of distinct message items where logged.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG51.json) · [Detection KQL](queries/MG51.kql) · [Full native authentication correlation KQL](correlations/MG51.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let WorkloadAudit = OfficeActivity
| where TimeGenerated >= ago(1d)
| where isempty(ResultStatus) or ResultStatus in~ ("Succeeded","Success","True","PartiallySucceeded")
| extend WorkToken=tostring(AppAccessContext.UniqueTokenId),
         WorkSession=tostring(AppAccessContext.AADSessionId)
| where isnotempty(WorkToken)
| project WorkToken, WorkSession, WorkTime=TimeGenerated, Operation,
          Workload=OfficeWorkload, WorkUser=UserId, WorkObject=OfficeObjectId,
          WorkDetails=strcat(tostring(Parameters), " ", tostring(OperationProperties), " ", tostring(ModifiedProperties)),
          MailboxOwner=MailboxOwnerUPN, WorkResult=ResultStatus,
          WorkAuditId=OfficeId, WorkTenant=OrganizationId,
          WorkApp=tostring(AppAccessContext.ClientAppId),
          WorkTargetType=TargetUserOrGroupType, WorkTargetName=TargetUserOrGroupName,
          WorkLabel=SensitivityLabelId, WorkSite=Site_,
          WorkResourcePath=Site_Url;
let EligibleWork = WorkloadAudit | where Operation in~ ("MailItemsAccessed","MessageBind","FolderBind");
let GraphHits = materialize(Success | where RequestMethod =~ "GET" and IsMail and (Path contains "/messages" or Path contains "/mailfolders"));
let Evidence = GraphHits
| where isnotempty(SignInActivityId)
| join kind=inner EligibleWork on $left.SignInActivityId==$right.WorkToken
| where (isempty(WorkTenant) or isempty(AadTenantId) or WorkTenant =~ AadTenantId) and abs(datetime_diff("minute",TimeGenerated,WorkTime))<=60
| summarize WorkAuditIds=make_set(WorkAuditId,50),WorkOperations=make_set(Operation,30),LatestWorkTime=max(WorkTime) by AadTenantId,RequestId;
GraphHits
| join kind=leftouter Evidence on AadTenantId,RequestId
| extend HasWorkloadEvidence=isnotnull(LatestWorkTime)
| summarize Requests=dcount(RequestId), MatchedGraphRequests=dcountif(RequestId,HasWorkloadEvidence), arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId,Bucket=bin(TimeGenerated,1h)
| where Requests>=100
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG51.kql).

<a id="mg52"></a>
#### MG52 — One app accesses multiple mailboxes

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Collection; T1114 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [OfficeActivity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity).
- **Evidence and correlation confidence:** Graph request signal; exact token workload enrichment when present.
- **Detection rationale:** Detect a caller/app reading at least ten distinct mailbox path identities in an hour; object-ID/UPN aliasing can overcount. Exact token workload evidence is optional.
- **Tuning / false positives / coverage:** Backup, compliance and mail security apps legitimately access many mailboxes.
- **Analyst investigation:** Identify all affected mailbox owners, app grant and business purpose.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG52.json) · [Detection KQL](queries/MG52.kql) · [Full native authentication correlation KQL](correlations/MG52.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let WorkloadAudit = OfficeActivity
| where TimeGenerated >= ago(1d)
| where isempty(ResultStatus) or ResultStatus in~ ("Succeeded","Success","True","PartiallySucceeded")
| extend WorkToken=tostring(AppAccessContext.UniqueTokenId),
         WorkSession=tostring(AppAccessContext.AADSessionId)
| where isnotempty(WorkToken)
| project WorkToken, WorkSession, WorkTime=TimeGenerated, Operation,
          Workload=OfficeWorkload, WorkUser=UserId, WorkObject=OfficeObjectId,
          WorkDetails=strcat(tostring(Parameters), " ", tostring(OperationProperties), " ", tostring(ModifiedProperties)),
          MailboxOwner=MailboxOwnerUPN, WorkResult=ResultStatus,
          WorkAuditId=OfficeId, WorkTenant=OrganizationId,
          WorkApp=tostring(AppAccessContext.ClientAppId),
          WorkTargetType=TargetUserOrGroupType, WorkTargetName=TargetUserOrGroupName,
          WorkLabel=SensitivityLabelId, WorkSite=Site_,
          WorkResourcePath=Site_Url;
let EligibleWork = WorkloadAudit | where Operation in~ ("MailItemsAccessed","MessageBind","FolderBind");
let GraphHits = materialize(Success | where RequestMethod =~ "GET" and IsMail and (Path contains "/messages" or Path contains "/mailfolders") and isnotempty(MailboxKey));
let Evidence = GraphHits
| where isnotempty(SignInActivityId)
| join kind=inner EligibleWork on $left.SignInActivityId==$right.WorkToken
| where (isempty(WorkTenant) or isempty(AadTenantId) or WorkTenant =~ AadTenantId) and abs(datetime_diff("minute",TimeGenerated,WorkTime))<=60
| summarize WorkAuditIds=make_set(WorkAuditId,50),WorkOperations=make_set(Operation,30),LatestWorkTime=max(WorkTime) by AadTenantId,RequestId;
GraphHits
| join kind=leftouter Evidence on AadTenantId,RequestId
| extend HasWorkloadEvidence=isnotnull(LatestWorkTime)
| summarize MailboxCount=dcount(MailboxKey), MatchedGraphRequests=dcountif(RequestId,HasWorkloadEvidence), arg_max(TimeGenerated,*), MailboxKeys=make_set(MailboxKey,50) by AadTenantId,ActorKey,AppId,Bucket=bin(TimeGenerated,1h)
| where MailboxCount>=10
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG52.kql).

<a id="mg53"></a>
#### MG53 — Unusual mailbox search activity

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Collection; T1114 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [OfficeActivity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity).
- **Evidence and correlation confidence:** Graph request signal; exact token workload enrichment when present.
- **Detection rationale:** Detect 30+ Graph mailbox query/search/filter requests by caller/app within an hour, optionally enrich with Exchange audit.
- **Tuning / false positives / coverage:** Search filters are normal; distinguish new app and sensitive target.
- **Analyst investigation:** Inspect query metadata safely, determine owner and review search audit coverage.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG53.json) · [Detection KQL](queries/MG53.kql) · [Full native authentication correlation KQL](correlations/MG53.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let WorkloadAudit = OfficeActivity
| where TimeGenerated >= ago(1d)
| where isempty(ResultStatus) or ResultStatus in~ ("Succeeded","Success","True","PartiallySucceeded")
| extend WorkToken=tostring(AppAccessContext.UniqueTokenId),
         WorkSession=tostring(AppAccessContext.AADSessionId)
| where isnotempty(WorkToken)
| project WorkToken, WorkSession, WorkTime=TimeGenerated, Operation,
          Workload=OfficeWorkload, WorkUser=UserId, WorkObject=OfficeObjectId,
          WorkDetails=strcat(tostring(Parameters), " ", tostring(OperationProperties), " ", tostring(ModifiedProperties)),
          MailboxOwner=MailboxOwnerUPN, WorkResult=ResultStatus,
          WorkAuditId=OfficeId, WorkTenant=OrganizationId,
          WorkApp=tostring(AppAccessContext.ClientAppId),
          WorkTargetType=TargetUserOrGroupType, WorkTargetName=TargetUserOrGroupName,
          WorkLabel=SensitivityLabelId, WorkSite=Site_,
          WorkResourcePath=Site_Url;
let EligibleWork = WorkloadAudit | where Operation in~ ("MailItemsAccessed","MessageBind","FolderBind");
let GraphHits = materialize(Success | where RequestMethod =~ "GET" and IsMail and (Path contains "/messages" or Path contains "/mailfolders") and (RequestUri contains "$search" or RequestUri contains "%24search" or RequestUri contains "$filter" or RequestUri contains "%24filter"));
let Evidence = GraphHits
| where isnotempty(SignInActivityId)
| join kind=inner EligibleWork on $left.SignInActivityId==$right.WorkToken
| where (isempty(WorkTenant) or isempty(AadTenantId) or WorkTenant =~ AadTenantId) and abs(datetime_diff("minute",TimeGenerated,WorkTime))<=60
| summarize WorkAuditIds=make_set(WorkAuditId,50),WorkOperations=make_set(Operation,30),LatestWorkTime=max(WorkTime) by AadTenantId,RequestId;
GraphHits
| join kind=leftouter Evidence on AadTenantId,RequestId
| extend HasWorkloadEvidence=isnotnull(LatestWorkTime)
| summarize Requests=dcount(RequestId), MatchedGraphRequests=dcountif(RequestId,HasWorkloadEvidence), arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId,Bucket=bin(TimeGenerated,1h)
| where Requests>=30
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG53.kql).

<a id="mg54"></a>
#### MG54 — High-volume mailbox attachment retrieval

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Collection; T1114 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [OfficeActivity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity).
- **Evidence and correlation confidence:** Graph request signal; exact token workload enrichment when present.
- **Detection rationale:** Detect 50+ Graph mail attachment retrieval or enumeration requests by actor/app in an hour, optionally enrich with attachment audit.
- **Tuning / false positives / coverage:** Archive, antivirus and backup workflows can retrieve many attachments.
- **Analyst investigation:** Review mailbox and affected items; confirm data sensitivity.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG54.json) · [Detection KQL](queries/MG54.kql) · [Full native authentication correlation KQL](correlations/MG54.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let WorkloadAudit = OfficeActivity
| where TimeGenerated >= ago(1d)
| where isempty(ResultStatus) or ResultStatus in~ ("Succeeded","Success","True","PartiallySucceeded")
| extend WorkToken=tostring(AppAccessContext.UniqueTokenId),
         WorkSession=tostring(AppAccessContext.AADSessionId)
| where isnotempty(WorkToken)
| project WorkToken, WorkSession, WorkTime=TimeGenerated, Operation,
          Workload=OfficeWorkload, WorkUser=UserId, WorkObject=OfficeObjectId,
          WorkDetails=strcat(tostring(Parameters), " ", tostring(OperationProperties), " ", tostring(ModifiedProperties)),
          MailboxOwner=MailboxOwnerUPN, WorkResult=ResultStatus,
          WorkAuditId=OfficeId, WorkTenant=OrganizationId,
          WorkApp=tostring(AppAccessContext.ClientAppId),
          WorkTargetType=TargetUserOrGroupType, WorkTargetName=TargetUserOrGroupName,
          WorkLabel=SensitivityLabelId, WorkSite=Site_,
          WorkResourcePath=Site_Url;
let EligibleWork = WorkloadAudit | where Operation in~ ("AttachmentAccess","MailItemsAccessed");
let GraphHits = materialize(Success | where RequestMethod =~ "GET" and IsMail and (Path contains "/messages" or Path contains "/mailfolders") and Path contains "/attachments");
let Evidence = GraphHits
| where isnotempty(SignInActivityId)
| join kind=inner EligibleWork on $left.SignInActivityId==$right.WorkToken
| where (isempty(WorkTenant) or isempty(AadTenantId) or WorkTenant =~ AadTenantId) and abs(datetime_diff("minute",TimeGenerated,WorkTime))<=60
| summarize WorkAuditIds=make_set(WorkAuditId,50),WorkOperations=make_set(Operation,30),LatestWorkTime=max(WorkTime) by AadTenantId,RequestId;
GraphHits
| join kind=leftouter Evidence on AadTenantId,RequestId
| extend HasWorkloadEvidence=isnotnull(LatestWorkTime)
| summarize Requests=dcount(RequestId), MatchedGraphRequests=dcountif(RequestId,HasWorkloadEvidence), arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId,Bucket=bin(TimeGenerated,1h)
| where Requests>=50
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG54.kql).

<a id="mg55"></a>
#### MG55 — Unexpected inbox rule creation or modification

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Collection; T1114 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [OfficeActivity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity).
- **Evidence and correlation confidence:** Graph request signal; exact token workload enrichment when present.
- **Detection rationale:** Detect a successful Graph inbox-rule write. The audit record is optional evidence; URI alone cannot reveal forwarding or deletion action.
- **Tuning / false positives / coverage:** Rule synchronization and user mail organization are normal; check forwarding or deletion actions.
- **Analyst investigation:** Inspect workload parameters and exact new rule actions; verify user intent.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG55.json) · [Detection KQL](queries/MG55.kql) · [Full native authentication correlation KQL](correlations/MG55.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let WorkloadAudit = OfficeActivity
| where TimeGenerated >= ago(1d)
| where isempty(ResultStatus) or ResultStatus in~ ("Succeeded","Success","True","PartiallySucceeded")
| extend WorkToken=tostring(AppAccessContext.UniqueTokenId),
         WorkSession=tostring(AppAccessContext.AADSessionId)
| where isnotempty(WorkToken)
| project WorkToken, WorkSession, WorkTime=TimeGenerated, Operation,
          Workload=OfficeWorkload, WorkUser=UserId, WorkObject=OfficeObjectId,
          WorkDetails=strcat(tostring(Parameters), " ", tostring(OperationProperties), " ", tostring(ModifiedProperties)),
          MailboxOwner=MailboxOwnerUPN, WorkResult=ResultStatus,
          WorkAuditId=OfficeId, WorkTenant=OrganizationId,
          WorkApp=tostring(AppAccessContext.ClientAppId),
          WorkTargetType=TargetUserOrGroupType, WorkTargetName=TargetUserOrGroupName,
          WorkLabel=SensitivityLabelId, WorkSite=Site_,
          WorkResourcePath=Site_Url;
let EligibleWork = WorkloadAudit | where Operation in~ ("New-InboxRule","Set-InboxRule","UpdateInboxRules");
let GraphHits = materialize(Success | where IsWrite and IsMail and Path contains "/messagerules");
let Evidence = GraphHits
| where isnotempty(SignInActivityId)
| join kind=inner EligibleWork on $left.SignInActivityId==$right.WorkToken
| where (isempty(WorkTenant) or isempty(AadTenantId) or WorkTenant =~ AadTenantId) and abs(datetime_diff("minute",TimeGenerated,WorkTime))<=60
| summarize WorkAuditIds=make_set(WorkAuditId,50),WorkOperations=make_set(Operation,30),LatestWorkTime=max(WorkTime) by AadTenantId,RequestId;
GraphHits
| join kind=leftouter Evidence on AadTenantId,RequestId
| extend HasWorkloadEvidence=isnotnull(LatestWorkTime)
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG55.kql).

<a id="mg56"></a>
#### MG56 — Mailbox forwarding behavior

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Collection; T1114 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [OfficeActivity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity).
- **Evidence and correlation confidence:** Exact token; related workload operation, not per-request proof.
- **Detection rationale:** Correlate successful Graph API activity in the matching mailbox resource path with a relevant Exchange audit operation via shared token and a 60-minute window.
- **Tuning / false positives / coverage:** Require forwarding-related audit properties; forwarding alone may be authorized.
- **Analyst investigation:** Inspect recipient domain, rule/forward destination and message trace.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG56.json) · [Detection KQL](queries/MG56.kql) · [Full native authentication correlation KQL](correlations/MG56.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let WorkloadAudit = OfficeActivity
| where TimeGenerated >= ago(1d)
| where isempty(ResultStatus) or ResultStatus in~ ("Succeeded","Success","True","PartiallySucceeded")
| extend WorkToken=tostring(AppAccessContext.UniqueTokenId),
         WorkSession=tostring(AppAccessContext.AADSessionId)
| where isnotempty(WorkToken)
| project WorkToken, WorkSession, WorkTime=TimeGenerated, Operation,
          Workload=OfficeWorkload, WorkUser=UserId, WorkObject=OfficeObjectId,
          WorkDetails=strcat(tostring(Parameters), " ", tostring(OperationProperties), " ", tostring(ModifiedProperties)),
          MailboxOwner=MailboxOwnerUPN, WorkResult=ResultStatus,
          WorkAuditId=OfficeId, WorkTenant=OrganizationId,
          WorkApp=tostring(AppAccessContext.ClientAppId),
          WorkTargetType=TargetUserOrGroupType, WorkTargetName=TargetUserOrGroupName,
          WorkLabel=SensitivityLabelId, WorkSite=Site_,
          WorkResourcePath=Site_Url;
let Relevant = WorkloadAudit | where Operation in~ ("New-InboxRule","Set-InboxRule","UpdateInboxRules","Set-Mailbox") | where WorkDetails matches regex @"(?i)(ForwardTo|ForwardAsAttachmentTo|RedirectTo|ForwardingSmtpAddress|ForwardingAddress)";
Success
| where IsWrite and IsMail and (Path contains "/messagerules" or Path contains "/mailboxsettings")
| where isnotempty(SignInActivityId)
| join kind=inner Relevant on $left.SignInActivityId == $right.WorkToken
| where (isempty(WorkTenant) or isempty(AadTenantId) or WorkTenant =~ AadTenantId) and abs(datetime_diff("minute", TimeGenerated, WorkTime)) <= 60
| summarize arg_max(WorkTime, *) by RequestId
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG56.kql).

<a id="mg57"></a>
#### MG57 — Mass email sending with outgoing email evidence

- **Severity / schedule:** High | frequency `PT30M` | query period `P14D` | disabled by default.
- **ATT&CK:** InitialAccess; T1566 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [IdentityInfo](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/identityinfo), [EmailEvents](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/emailevents).
- **Evidence and correlation confidence:** User email and time; not per-message linkage.
- **Detection rationale:** Find 30+ successful send/reply/forward Graph requests in one hour by a delegated user and correlate outbound mail telemetry using normalized sender address.
- **Tuning / false positives / coverage:** Shared mailboxes and app-only senders require target mapping; aliases, BCC and multiple recipients differ from API call counts.
- **Analyst investigation:** Review email direction, recipients, delivery and suspicious subjects; confirm sending app.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG57.json) · [Detection KQL](queries/MG57.kql) · [Full native authentication correlation KQL](correlations/MG57.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let Identities = IdentityInfo
| where TimeGenerated >= ago(14d)
| where isnotempty(AccountObjectId)
| summarize arg_max(TimeGenerated, *) by AccountObjectId
| project IdentityId=tolower(AccountObjectId), UPN=tolower(AccountUPN),
          RolesAssigned=tostring(AssignedRoles), BlastRadius;
let Senders=Identities|where isnotempty(UPN);
let Outgoing=EmailEvents|where TimeGenerated>=ago(3h) and EmailDirection in~ ("Outbound","Intra-org")
| extend Sender=tolower(SenderFromAddress)|where isnotempty(Sender)
| summarize MailCount=dcount(NetworkMessageId) by Sender,Bucket=bin(TimeGenerated,1h);
Success
| where RequestMethod =~ "POST" and IsMail and Path matches regex @"(/sendmail|/send|/reply|/replyall|/forward)(/|$)" and isnotempty(UserId)
| summarize Requests=dcount(RequestId),arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId,Bucket=bin(TimeGenerated,1h)
| where Requests>=30
| join kind=inner Senders on $left.UserId == $right.IdentityId
| join kind=inner Outgoing on $left.UPN == $right.Sender, Bucket
| where MailCount>=20
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG57.kql).

<a id="mg58"></a>
#### MG58 — Suspicious OAuth consent followed by sending email

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Persistence, InitialAccess; T1098, T1566 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs), [OfficeActivity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity).
- **Evidence and correlation confidence:** Client SP/time + optional token workload context.
- **Detection rationale:** Match email-sending Graph requests by client SP to recent consent; enrich with related token-linked Send audit when available, but do not suppress the Graph signal when workload audit is missing.
- **Tuning / false positives / coverage:** Approved mail applications can send after consent; validate client SP, actual delivery and recipient via Exchange audit/message trace.
- **Analyst investigation:** Validate consent, app publisher, mailbox sender, recipients and email trace.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG58.json) · [Detection KQL](queries/MG58.kql) · [Full native authentication correlation KQL](correlations/MG58.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let WorkloadAudit = OfficeActivity
| where TimeGenerated >= ago(1d)
| where isempty(ResultStatus) or ResultStatus in~ ("Succeeded","Success","True","PartiallySucceeded")
| extend WorkToken=tostring(AppAccessContext.UniqueTokenId),
         WorkSession=tostring(AppAccessContext.AADSessionId)
| where isnotempty(WorkToken)
| project WorkToken, WorkSession, WorkTime=TimeGenerated, Operation,
          Workload=OfficeWorkload, WorkUser=UserId, WorkObject=OfficeObjectId,
          WorkDetails=strcat(tostring(Parameters), " ", tostring(OperationProperties), " ", tostring(ModifiedProperties)),
          MailboxOwner=MailboxOwnerUPN, WorkResult=ResultStatus,
          WorkAuditId=OfficeId, WorkTenant=OrganizationId,
          WorkApp=tostring(AppAccessContext.ClientAppId),
          WorkTargetType=TargetUserOrGroupType, WorkTargetName=TargetUserOrGroupName,
          WorkLabel=SensitivityLabelId, WorkSite=Site_,
          WorkResourcePath=Site_Url;
let GrantAudit = AuditLogs
| where TimeGenerated >= ago(1d) and (Result =~ "success" or ResultType =~ "Success")
| where OperationName in~ ("Consent to application","Add delegated permission grant","Add app role assignment to service principal","Add app role assignment to the service principal")
| extend GrantTime=coalesce(ActivityDateTime,TimeGenerated),
    GrantActor=tolower(coalesce(tostring(InitiatedBy.user.id),tostring(InitiatedBy.app.servicePrincipalId),tostring(InitiatedBy.app.appId))),
    GrantId=Id, GrantAction=OperationName,
    PositionOneId=iff(tostring(TargetResources[1].type) =~ "ServicePrincipal",tolower(tostring(TargetResources[1].id)),"")
| mv-expand T=TargetResources
| extend TId=tolower(tostring(T.id)), TType=tostring(T.type)
| mv-expand Prop=iff(coalesce(array_length(T.modifiedProperties),0)>0,T.modifiedProperties,dynamic([{}]))
| extend PropName=tostring(Prop.displayName), NewVal=tostring(parse_json(tostring(Prop.newValue))), OldVal=tostring(parse_json(tostring(Prop.oldValue)))
| summarize ExplicitSP=make_set_if(tolower(extract(@"(?i)([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})",1,NewVal)),PropName =~ "ServicePrincipal.ObjectID" and isnotempty(extract(@"(?i)([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})",1,NewVal)),20),
    DirectConsentSP=make_set_if(TId,GrantAction =~ "Consent to application" and TType =~ "ServicePrincipal" and isnotempty(TId),20),
    GrantPermissions=make_set_if(NewVal,PropName in~ ("AppRole.Value","DelegatedPermissionGrant.Scope","ConsentAction.Permissions") and isnotempty(NewVal),50),
    AdminFlag=countif(PropName contains "IsAdminConsent" and NewVal =~ "true"),
    AllPrincipals=countif((PropName contains "ConsentType" and NewVal =~ "AllPrincipals") or (PropName =~ "ConsentAction.Permissions" and NewVal contains "AllPrincipals")),
    arg_max(GrantTime,*) by GrantId, GrantAction, GrantActor, PositionOneId
| extend GrantMatchMethod=case(array_length(ExplicitSP)>0,"Explicit ServicePrincipal.ObjectID",
    array_length(DirectConsentSP)>0,"Direct consent target service principal",
    isnotempty(PositionOneId) and GrantAction !~ "Consent to application","TargetResources[1] typed SP - verify client","Unresolved")
| extend ClientSPs=case(array_length(ExplicitSP)>0,ExplicitSP,array_length(DirectConsentSP)>0,DirectConsentSP,
    GrantAction !~ "Consent to application" and isnotempty(PositionOneId),pack_array(PositionOneId),dynamic([]))
| mv-expand ClientSP=ClientSPs
| extend GrantClientId=tolower(tostring(ClientSP)), GrantPermissionText=strcat_array(GrantPermissions," "),
    GrantIsTenantWide=AdminFlag>0 or AllPrincipals>0 or GrantAction contains "app role"
| where isnotempty(GrantClientId)
| project GrantTime,GrantId,GrantActor,GrantAction,GrantClientId,GrantMatchMethod,GrantPermissionText,GrantIsTenantWide;
let EligibleGrants=GrantAudit | where true;
let GrantHits=materialize(
Success
| where (RequestMethod =~ "POST" and IsMail and Path matches regex @"(/sendmail|/send|/reply|/replyall|/forward)(/|$)") and isnotempty(ServicePrincipalId)
| extend ClientSP=tolower(ServicePrincipalId)
| join kind=inner EligibleGrants on $left.ClientSP == $right.GrantClientId
| where TimeGenerated between (GrantTime .. GrantTime+1d)
| summarize arg_max(GrantTime,*) by RequestId
);
let Sends=GrantHits
| where isnotempty(SignInActivityId)
| join kind=inner (WorkloadAudit|where Operation in~ ("Send","SendAs","SendOnBehalf")) on $left.SignInActivityId==$right.WorkToken
| where (isempty(WorkTenant) or isempty(AadTenantId) or WorkTenant =~ AadTenantId) and abs(datetime_diff("minute",TimeGenerated,WorkTime))<=60
| summarize RelatedSendAudits=make_set(WorkAuditId,30), LastSendAudit=max(WorkTime) by AadTenantId,RequestId;
GrantHits
| join kind=leftouter Sends on AadTenantId,RequestId
| extend RelatedSendAudit=isnotnull(LastSendAudit)
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG58.kql).

<a id="mg59"></a>
#### MG59 — Mass message deletion or movement

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Impact; T1070 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [OfficeActivity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity).
- **Evidence and correlation confidence:** Graph request signal; exact token workload enrichment when present.
- **Detection rationale:** Detect 50+ successful Exchange message move/delete requests by actor/app in one hour; optional workload evidence corroborates actual actions.
- **Tuning / false positives / coverage:** Mailbox cleanup, retention and migrations may be expected.
- **Analyst investigation:** Inspect affected items, folder destinations and legitimate retention policy.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG59.json) · [Detection KQL](queries/MG59.kql) · [Full native authentication correlation KQL](correlations/MG59.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let WorkloadAudit = OfficeActivity
| where TimeGenerated >= ago(1d)
| where isempty(ResultStatus) or ResultStatus in~ ("Succeeded","Success","True","PartiallySucceeded")
| extend WorkToken=tostring(AppAccessContext.UniqueTokenId),
         WorkSession=tostring(AppAccessContext.AADSessionId)
| where isnotempty(WorkToken)
| project WorkToken, WorkSession, WorkTime=TimeGenerated, Operation,
          Workload=OfficeWorkload, WorkUser=UserId, WorkObject=OfficeObjectId,
          WorkDetails=strcat(tostring(Parameters), " ", tostring(OperationProperties), " ", tostring(ModifiedProperties)),
          MailboxOwner=MailboxOwnerUPN, WorkResult=ResultStatus,
          WorkAuditId=OfficeId, WorkTenant=OrganizationId,
          WorkApp=tostring(AppAccessContext.ClientAppId),
          WorkTargetType=TargetUserOrGroupType, WorkTargetName=TargetUserOrGroupName,
          WorkLabel=SensitivityLabelId, WorkSite=Site_,
          WorkResourcePath=Site_Url;
let EligibleWork = WorkloadAudit | where Operation in~ ("Move","MoveToDeletedItems","SoftDelete","HardDelete");
let GraphHits = materialize(Success | where IsMail and ((RequestMethod =~ "DELETE" and Path contains "/messages") or (RequestMethod =~ "POST" and Path contains "/move")));
let Evidence = GraphHits
| where isnotempty(SignInActivityId)
| join kind=inner EligibleWork on $left.SignInActivityId==$right.WorkToken
| where (isempty(WorkTenant) or isempty(AadTenantId) or WorkTenant =~ AadTenantId) and abs(datetime_diff("minute",TimeGenerated,WorkTime))<=60
| summarize WorkAuditIds=make_set(WorkAuditId,50),WorkOperations=make_set(Operation,30),LatestWorkTime=max(WorkTime) by AadTenantId,RequestId;
GraphHits
| join kind=leftouter Evidence on AadTenantId,RequestId
| extend HasWorkloadEvidence=isnotnull(LatestWorkTime)
| summarize Requests=dcount(RequestId), MatchedGraphRequests=dcountif(RequestId,HasWorkloadEvidence), arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId,Bucket=bin(TimeGenerated,1h)
| where Requests>=50
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG59.kql).

<a id="mg60"></a>
#### MG60 — Mailbox settings changed unexpectedly

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Collection; T1114 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [OfficeActivity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity).
- **Evidence and correlation confidence:** Graph request signal; exact token workload enrichment when present.
- **Detection rationale:** Detect successful Graph mailbox-settings change with optional Exchange audit; review the setting actually modified.
- **Tuning / false positives / coverage:** Mailbox settings changes are not inherently suspicious; confirm actual operation and account.
- **Analyst investigation:** Review old and new settings and change history.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG60.json) · [Detection KQL](queries/MG60.kql) · [Full native authentication correlation KQL](correlations/MG60.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let WorkloadAudit = OfficeActivity
| where TimeGenerated >= ago(1d)
| where isempty(ResultStatus) or ResultStatus in~ ("Succeeded","Success","True","PartiallySucceeded")
| extend WorkToken=tostring(AppAccessContext.UniqueTokenId),
         WorkSession=tostring(AppAccessContext.AADSessionId)
| where isnotempty(WorkToken)
| project WorkToken, WorkSession, WorkTime=TimeGenerated, Operation,
          Workload=OfficeWorkload, WorkUser=UserId, WorkObject=OfficeObjectId,
          WorkDetails=strcat(tostring(Parameters), " ", tostring(OperationProperties), " ", tostring(ModifiedProperties)),
          MailboxOwner=MailboxOwnerUPN, WorkResult=ResultStatus,
          WorkAuditId=OfficeId, WorkTenant=OrganizationId,
          WorkApp=tostring(AppAccessContext.ClientAppId),
          WorkTargetType=TargetUserOrGroupType, WorkTargetName=TargetUserOrGroupName,
          WorkLabel=SensitivityLabelId, WorkSite=Site_,
          WorkResourcePath=Site_Url;
let EligibleWork = WorkloadAudit | where Operation in~ ("Set-Mailbox","Set-MailboxRegionalConfiguration","Set-MailboxAutoReplyConfiguration","UpdateInboxRules");
let GraphHits = materialize(Success | where IsWrite and IsMail and Path contains "/mailboxsettings");
let Evidence = GraphHits
| where isnotempty(SignInActivityId)
| join kind=inner EligibleWork on $left.SignInActivityId==$right.WorkToken
| where (isempty(WorkTenant) or isempty(AadTenantId) or WorkTenant =~ AadTenantId) and abs(datetime_diff("minute",TimeGenerated,WorkTime))<=60
| summarize WorkAuditIds=make_set(WorkAuditId,50),WorkOperations=make_set(Operation,30),LatestWorkTime=max(WorkTime) by AadTenantId,RequestId;
GraphHits
| join kind=leftouter Evidence on AadTenantId,RequestId
| extend HasWorkloadEvidence=isnotnull(LatestWorkTime)
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG60.kql).

<a id="mg61"></a>
#### MG61 — Priority mailbox access with native workload evidence

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Collection; T1114 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [OfficeActivity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity), `Watchlist:MGPriorityIdentities`.
- **Evidence and correlation confidence:** Exact token plus mailbox audit identity.
- **Detection rationale:** Match a successful Graph mail read to Exchange audit using exact token; identify priority mailbox via owner UPN watchlist.
- **Tuning / false positives / coverage:** Add priority mailbox UPNs, not only user GUIDs; approve necessary mail clients.
- **Analyst investigation:** Verify mailbox owner, accessed operations, app grant and actor identity.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG61.json) · [Detection KQL](queries/MG61.kql) · [Full native authentication correlation KQL](correlations/MG61.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let WorkloadAudit = OfficeActivity
| where TimeGenerated >= ago(1d)
| where isempty(ResultStatus) or ResultStatus in~ ("Succeeded","Success","True","PartiallySucceeded")
| extend WorkToken=tostring(AppAccessContext.UniqueTokenId),
         WorkSession=tostring(AppAccessContext.AADSessionId)
| where isnotempty(WorkToken)
| project WorkToken, WorkSession, WorkTime=TimeGenerated, Operation,
          Workload=OfficeWorkload, WorkUser=UserId, WorkObject=OfficeObjectId,
          WorkDetails=strcat(tostring(Parameters), " ", tostring(OperationProperties), " ", tostring(ModifiedProperties)),
          MailboxOwner=MailboxOwnerUPN, WorkResult=ResultStatus,
          WorkAuditId=OfficeId, WorkTenant=OrganizationId,
          WorkApp=tostring(AppAccessContext.ClientAppId),
          WorkTargetType=TargetUserOrGroupType, WorkTargetName=TargetUserOrGroupName,
          WorkLabel=SensitivityLabelId, WorkSite=Site_,
          WorkResourcePath=Site_Url;
let Priority=_GetWatchlist("MGPriorityIdentities") | project WatchKey=tolower(tostring(SearchKey)) | where isnotempty(WatchKey) and WatchKey!="00000000-0000-0000-0000-000000000000" | distinct WatchKey;
let Relevant=WorkloadAudit|where Operation in~ ("MailItemsAccessed","MessageBind","FolderBind") and isnotempty(MailboxOwner)
| extend MailboxKey=tolower(MailboxOwner)
| join kind=inner Priority on $left.MailboxKey == $right.WatchKey;
Success
| where RequestMethod =~ "GET" and IsMail and (Path contains "/messages" or Path contains "/mailfolders") and isnotempty(SignInActivityId)
| join kind=inner Relevant on $left.SignInActivityId == $right.WorkToken
| where (isempty(WorkTenant) or isempty(AadTenantId) or WorkTenant =~ AadTenantId) and abs(datetime_diff("minute",TimeGenerated,WorkTime)) <= 60
| summarize arg_max(WorkTime,*) by RequestId
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG61.kql).

<a id="mg62"></a>
#### MG62 — Contact or calendar data collection

- **Severity / schedule:** Medium | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Collection; T1114 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [OfficeActivity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity).
- **Evidence and correlation confidence:** Graph request signal; exact token workload enrichment when present.
- **Detection rationale:** Detect high-volume Exchange calendar/contact API requests by actor/app in an hour. Office audit is optional context and may not log equivalent read operations.
- **Tuning / false positives / coverage:** Calendar sync produces high request volumes. Audit events may not capture direct contact/calendar reads.
- **Analyst investigation:** Verify target users, app purpose, scope and record availability.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG62.json) · [Detection KQL](queries/MG62.kql) · [Full native authentication correlation KQL](correlations/MG62.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let WorkloadAudit = OfficeActivity
| where TimeGenerated >= ago(1d)
| where isempty(ResultStatus) or ResultStatus in~ ("Succeeded","Success","True","PartiallySucceeded")
| extend WorkToken=tostring(AppAccessContext.UniqueTokenId),
         WorkSession=tostring(AppAccessContext.AADSessionId)
| where isnotempty(WorkToken)
| project WorkToken, WorkSession, WorkTime=TimeGenerated, Operation,
          Workload=OfficeWorkload, WorkUser=UserId, WorkObject=OfficeObjectId,
          WorkDetails=strcat(tostring(Parameters), " ", tostring(OperationProperties), " ", tostring(ModifiedProperties)),
          MailboxOwner=MailboxOwnerUPN, WorkResult=ResultStatus,
          WorkAuditId=OfficeId, WorkTenant=OrganizationId,
          WorkApp=tostring(AppAccessContext.ClientAppId),
          WorkTargetType=TargetUserOrGroupType, WorkTargetName=TargetUserOrGroupName,
          WorkLabel=SensitivityLabelId, WorkSite=Site_,
          WorkResourcePath=Site_Url;
let EligibleWork = WorkloadAudit | where Operation in~ ("MailItemsAccessed","FolderBind","MessageBind","Create","Update");
let GraphHits = materialize(Success | where RequestMethod =~ "GET" and Path matches regex @"^/(me|users/[^/]+)/(contacts|contactfolders|calendar|calendars|calendarview|events)(/|$)");
let Evidence = GraphHits
| where isnotempty(SignInActivityId)
| join kind=inner EligibleWork on $left.SignInActivityId==$right.WorkToken
| where (isempty(WorkTenant) or isempty(AadTenantId) or WorkTenant =~ AadTenantId) and abs(datetime_diff("minute",TimeGenerated,WorkTime))<=60
| summarize WorkAuditIds=make_set(WorkAuditId,50),WorkOperations=make_set(Operation,30),LatestWorkTime=max(WorkTime) by AadTenantId,RequestId;
GraphHits
| join kind=leftouter Evidence on AadTenantId,RequestId
| extend HasWorkloadEvidence=isnotnull(LatestWorkTime)
| summarize Requests=dcount(RequestId), MatchedGraphRequests=dcountif(RequestId,HasWorkloadEvidence), arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId,Bucket=bin(TimeGenerated,1h)
| where Requests>=100
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG62.kql).

### SharePoint, OneDrive and Teams

| ID | Candidate | Severity | Extra detection dependencies |
|---|---|---|---|
| [MG63](#mg63) | Mass SharePoint or OneDrive content retrieval | High | OfficeActivity |
| [MG64](#mg64) | High file API response volume | High | OfficeActivity |
| [MG65](#mg65) | Unfamiliar app accesses sensitivity-labelled files | High | OfficeActivity |
| [MG66](#mg66) | External sharing permission changes | High | OfficeActivity |
| [MG67](#mg67) | Anonymous sharing link created | High | OfficeActivity |
| [MG68](#mg68) | Mass file deletion or modification | High | OfficeActivity |
| [MG69](#mg69) | Cross-site collection | High | OfficeActivity |
| [MG70](#mg70) | Teams chat or channel message collection | High | OfficeActivity |
| [MG71](#mg71) | Mass Teams message posting | High | OfficeActivity |
| [MG72](#mg72) | Unexpected Teams membership or app installation changes | Medium | OfficeActivity |

<a id="mg63"></a>
#### MG63 — Mass SharePoint or OneDrive content retrieval

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Collection; T1530 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [OfficeActivity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity).
- **Evidence and correlation confidence:** Graph request signal; exact token workload enrichment when present.
- **Detection rationale:** Detect high-volume Graph site/drive API retrieval or enumeration requests (100 per actor/app per hour); optional file access/download audit.
- **Tuning / false positives / coverage:** Sync, indexing and backup tools may be high volume.
- **Analyst investigation:** Validate actual file access/download records, app identity and data owner.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG63.json) · [Detection KQL](queries/MG63.kql) · [Full native authentication correlation KQL](correlations/MG63.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let WorkloadAudit = OfficeActivity
| where TimeGenerated >= ago(1d)
| where isempty(ResultStatus) or ResultStatus in~ ("Succeeded","Success","True","PartiallySucceeded")
| extend WorkToken=tostring(AppAccessContext.UniqueTokenId),
         WorkSession=tostring(AppAccessContext.AADSessionId)
| where isnotempty(WorkToken)
| project WorkToken, WorkSession, WorkTime=TimeGenerated, Operation,
          Workload=OfficeWorkload, WorkUser=UserId, WorkObject=OfficeObjectId,
          WorkDetails=strcat(tostring(Parameters), " ", tostring(OperationProperties), " ", tostring(ModifiedProperties)),
          MailboxOwner=MailboxOwnerUPN, WorkResult=ResultStatus,
          WorkAuditId=OfficeId, WorkTenant=OrganizationId,
          WorkApp=tostring(AppAccessContext.ClientAppId),
          WorkTargetType=TargetUserOrGroupType, WorkTargetName=TargetUserOrGroupName,
          WorkLabel=SensitivityLabelId, WorkSite=Site_,
          WorkResourcePath=Site_Url;
let EligibleWork = WorkloadAudit | where Operation in~ ("FileAccessed","FileDownloaded","FileSyncDownloadedFull");
let GraphHits = materialize(Success | where RequestMethod =~ "GET" and IsFiles);
let Evidence = GraphHits
| where isnotempty(SignInActivityId)
| join kind=inner EligibleWork on $left.SignInActivityId==$right.WorkToken
| where (isempty(WorkTenant) or isempty(AadTenantId) or WorkTenant =~ AadTenantId) and abs(datetime_diff("minute",TimeGenerated,WorkTime))<=60
| summarize WorkAuditIds=make_set(WorkAuditId,50),WorkOperations=make_set(Operation,30),LatestWorkTime=max(WorkTime) by AadTenantId,RequestId;
GraphHits
| join kind=leftouter Evidence on AadTenantId,RequestId
| extend HasWorkloadEvidence=isnotnull(LatestWorkTime)
| summarize Requests=dcount(RequestId), MatchedGraphRequests=dcountif(RequestId,HasWorkloadEvidence), arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId,Bucket=bin(TimeGenerated,1h)
| where Requests>=100
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG63.kql).

<a id="mg64"></a>
#### MG64 — High file API response volume

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Collection; T1530 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [OfficeActivity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity).
- **Evidence and correlation confidence:** Graph request signal; exact token workload enrichment when present.
- **Detection rationale:** Detect at least 50 MiB of successful Graph response data from drive/site APIs within one hour. Response bytes are not proof of actual downloads; file audit adds optional corroboration.
- **Tuning / false positives / coverage:** API response volume is not exact downloaded content; baseline by app and workload.
- **Analyst investigation:** Check downloaded files, distinct objects and expected business operation.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG64.json) · [Detection KQL](queries/MG64.kql) · [Full native authentication correlation KQL](correlations/MG64.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let WorkloadAudit = OfficeActivity
| where TimeGenerated >= ago(1d)
| where isempty(ResultStatus) or ResultStatus in~ ("Succeeded","Success","True","PartiallySucceeded")
| extend WorkToken=tostring(AppAccessContext.UniqueTokenId),
         WorkSession=tostring(AppAccessContext.AADSessionId)
| where isnotempty(WorkToken)
| project WorkToken, WorkSession, WorkTime=TimeGenerated, Operation,
          Workload=OfficeWorkload, WorkUser=UserId, WorkObject=OfficeObjectId,
          WorkDetails=strcat(tostring(Parameters), " ", tostring(OperationProperties), " ", tostring(ModifiedProperties)),
          MailboxOwner=MailboxOwnerUPN, WorkResult=ResultStatus,
          WorkAuditId=OfficeId, WorkTenant=OrganizationId,
          WorkApp=tostring(AppAccessContext.ClientAppId),
          WorkTargetType=TargetUserOrGroupType, WorkTargetName=TargetUserOrGroupName,
          WorkLabel=SensitivityLabelId, WorkSite=Site_,
          WorkResourcePath=Site_Url;
let EligibleWork = WorkloadAudit | where Operation in~ ("FileAccessed","FileDownloaded","FileSyncDownloadedFull");
let GraphHits = materialize(Success | where RequestMethod =~ "GET" and IsFiles);
let Evidence = GraphHits
| where isnotempty(SignInActivityId)
| join kind=inner EligibleWork on $left.SignInActivityId==$right.WorkToken
| where (isempty(WorkTenant) or isempty(AadTenantId) or WorkTenant =~ AadTenantId) and abs(datetime_diff("minute",TimeGenerated,WorkTime))<=60
| summarize WorkAuditIds=make_set(WorkAuditId,50),WorkOperations=make_set(Operation,30),LatestWorkTime=max(WorkTime) by AadTenantId,RequestId;
GraphHits
| join kind=leftouter Evidence on AadTenantId,RequestId
| extend HasWorkloadEvidence=isnotnull(LatestWorkTime)
| summarize ResponseBytes=sum(ResponseSizeBytes), MatchedGraphRequests=dcountif(RequestId,HasWorkloadEvidence), arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId,Bucket=bin(TimeGenerated,1h)
| where ResponseBytes>=52428800
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG64.kql).

<a id="mg65"></a>
#### MG65 — Unfamiliar app accesses sensitivity-labelled files

- **Severity / schedule:** High | frequency `PT30M` | query period `P14D` | disabled by default.
- **ATT&CK:** Collection; T1530 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [OfficeActivity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity).
- **Evidence and correlation confidence:** Exact token; workload association, not exact file/transaction.
- **Detection rationale:** Match successful file API read to token-linked workload audit with a sensitivity label; require app/actor pair absent from file-read history in prior 14 days.
- **Tuning / false positives / coverage:** Any nonempty label is broad; filter high-sensitivity label IDs. New integrations and stale baselines can trigger. Validate app and identity ownership.
- **Analyst investigation:** Validate label, file owner and app business purpose.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG65.json) · [Detection KQL](queries/MG65.kql) · [Full native authentication correlation KQL](correlations/MG65.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let WorkloadAudit = OfficeActivity
| where TimeGenerated >= ago(1d)
| where isempty(ResultStatus) or ResultStatus in~ ("Succeeded","Success","True","PartiallySucceeded")
| extend WorkToken=tostring(AppAccessContext.UniqueTokenId),
         WorkSession=tostring(AppAccessContext.AADSessionId)
| where isnotempty(WorkToken)
| project WorkToken, WorkSession, WorkTime=TimeGenerated, Operation,
          Workload=OfficeWorkload, WorkUser=UserId, WorkObject=OfficeObjectId,
          WorkDetails=strcat(tostring(Parameters), " ", tostring(OperationProperties), " ", tostring(ModifiedProperties)),
          MailboxOwner=MailboxOwnerUPN, WorkResult=ResultStatus,
          WorkAuditId=OfficeId, WorkTenant=OrganizationId,
          WorkApp=tostring(AppAccessContext.ClientAppId),
          WorkTargetType=TargetUserOrGroupType, WorkTargetName=TargetUserOrGroupName,
          WorkLabel=SensitivityLabelId, WorkSite=Site_,
          WorkResourcePath=Site_Url;
let KnownFileApps = G(14d) | where Ok and TimeGenerated < ago(3h) and RequestMethod =~ "GET" and IsFiles | distinct AadTenantId, ActorKey, AppId;
let Relevant = WorkloadAudit | where Operation in~ ("FileAccessed","FileDownloaded","FileSyncDownloadedFull") | where isnotempty(WorkLabel);
Success
| where RequestMethod =~ "GET" and IsFiles
| join kind=leftanti KnownFileApps on AadTenantId, ActorKey, AppId
| where isnotempty(SignInActivityId)
| join kind=inner Relevant on $left.SignInActivityId == $right.WorkToken
| where (isempty(WorkTenant) or isempty(AadTenantId) or WorkTenant =~ AadTenantId) and abs(datetime_diff("minute", TimeGenerated, WorkTime)) <= 60
| summarize arg_max(WorkTime, *) by RequestId
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG65.kql).

<a id="mg66"></a>
#### MG66 — External sharing permission changes

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Impact; T1565 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [OfficeActivity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity).
- **Evidence and correlation confidence:** Exact token; workload association, not exact file/transaction.
- **Detection rationale:** Match successful Graph file permission/link mutation by exact token to a sharing audit record explicitly identifying a Guest or Partner target; does not assume every sharing operation is external.
- **Tuning / false positives / coverage:** External target type may be missing on some sharing records. Review actual recipient, organization and permission; approved guest collaboration is normal.
- **Analyst investigation:** Identify recipient, sharing type, link permissions and data sensitivity.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG66.json) · [Detection KQL](queries/MG66.kql) · [Full native authentication correlation KQL](correlations/MG66.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let WorkloadAudit = OfficeActivity
| where TimeGenerated >= ago(1d)
| where isempty(ResultStatus) or ResultStatus in~ ("Succeeded","Success","True","PartiallySucceeded")
| extend WorkToken=tostring(AppAccessContext.UniqueTokenId),
         WorkSession=tostring(AppAccessContext.AADSessionId)
| where isnotempty(WorkToken)
| project WorkToken, WorkSession, WorkTime=TimeGenerated, Operation,
          Workload=OfficeWorkload, WorkUser=UserId, WorkObject=OfficeObjectId,
          WorkDetails=strcat(tostring(Parameters), " ", tostring(OperationProperties), " ", tostring(ModifiedProperties)),
          MailboxOwner=MailboxOwnerUPN, WorkResult=ResultStatus,
          WorkAuditId=OfficeId, WorkTenant=OrganizationId,
          WorkApp=tostring(AppAccessContext.ClientAppId),
          WorkTargetType=TargetUserOrGroupType, WorkTargetName=TargetUserOrGroupName,
          WorkLabel=SensitivityLabelId, WorkSite=Site_,
          WorkResourcePath=Site_Url;
let Relevant = WorkloadAudit | where Operation in~ ("SharingInvitationCreated","SharingSet","AddedToSecureLink","SharingInvitationAccepted") | where WorkTargetType in~ ("Guest","Partner") ;
Success
| where IsWrite and IsFiles and (Path contains "/invite" or Path contains "/permissions" or Path contains "/createlink")
| where isnotempty(SignInActivityId)
| join kind=inner Relevant on $left.SignInActivityId == $right.WorkToken
| where (isempty(WorkTenant) or isempty(AadTenantId) or WorkTenant =~ AadTenantId) and abs(datetime_diff("minute", TimeGenerated, WorkTime)) <= 60
| summarize arg_max(WorkTime, *) by RequestId
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG66.kql).

<a id="mg67"></a>
#### MG67 — Anonymous sharing link created

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Impact; T1565 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [OfficeActivity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity).
- **Evidence and correlation confidence:** Exact token; workload association, not exact file/transaction.
- **Detection rationale:** Match the successful Graph resource request to relevant Microsoft 365 audit operations by exact token and time.
- **Tuning / false positives / coverage:** Organization-level link controls and approved external collaboration can explain this.
- **Analyst investigation:** Verify link scope, item, requester and whether it was subsequently used.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG67.json) · [Detection KQL](queries/MG67.kql) · [Full native authentication correlation KQL](correlations/MG67.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let WorkloadAudit = OfficeActivity
| where TimeGenerated >= ago(1d)
| where isempty(ResultStatus) or ResultStatus in~ ("Succeeded","Success","True","PartiallySucceeded")
| extend WorkToken=tostring(AppAccessContext.UniqueTokenId),
         WorkSession=tostring(AppAccessContext.AADSessionId)
| where isnotempty(WorkToken)
| project WorkToken, WorkSession, WorkTime=TimeGenerated, Operation,
          Workload=OfficeWorkload, WorkUser=UserId, WorkObject=OfficeObjectId,
          WorkDetails=strcat(tostring(Parameters), " ", tostring(OperationProperties), " ", tostring(ModifiedProperties)),
          MailboxOwner=MailboxOwnerUPN, WorkResult=ResultStatus,
          WorkAuditId=OfficeId, WorkTenant=OrganizationId,
          WorkApp=tostring(AppAccessContext.ClientAppId),
          WorkTargetType=TargetUserOrGroupType, WorkTargetName=TargetUserOrGroupName,
          WorkLabel=SensitivityLabelId, WorkSite=Site_,
          WorkResourcePath=Site_Url;
let Relevant = WorkloadAudit | where Operation =~ "AnonymousLinkCreated" ;
Success
| where RequestMethod =~ "POST" and IsFiles and Path contains "/createlink"
| where isnotempty(SignInActivityId)
| join kind=inner Relevant on $left.SignInActivityId == $right.WorkToken
| where (isempty(WorkTenant) or isempty(AadTenantId) or WorkTenant =~ AadTenantId) and abs(datetime_diff("minute", TimeGenerated, WorkTime)) <= 60
| summarize arg_max(WorkTime, *) by RequestId
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG67.kql).

<a id="mg68"></a>
#### MG68 — Mass file deletion or modification

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Impact; T1565 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [OfficeActivity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity).
- **Evidence and correlation confidence:** Graph request signal; exact token workload enrichment when present.
- **Detection rationale:** Detect 50+ candidate file/item mutation requests in an hour, with optional audit. Review verb, path, actual delta and distinction from list item operations.
- **Tuning / false positives / coverage:** Migration and sync jobs can modify large numbers of files.
- **Analyst investigation:** Confirm audit result, impacted site/object and restoration availability.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG68.json) · [Detection KQL](queries/MG68.kql) · [Full native authentication correlation KQL](correlations/MG68.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let WorkloadAudit = OfficeActivity
| where TimeGenerated >= ago(1d)
| where isempty(ResultStatus) or ResultStatus in~ ("Succeeded","Success","True","PartiallySucceeded")
| extend WorkToken=tostring(AppAccessContext.UniqueTokenId),
         WorkSession=tostring(AppAccessContext.AADSessionId)
| where isnotempty(WorkToken)
| project WorkToken, WorkSession, WorkTime=TimeGenerated, Operation,
          Workload=OfficeWorkload, WorkUser=UserId, WorkObject=OfficeObjectId,
          WorkDetails=strcat(tostring(Parameters), " ", tostring(OperationProperties), " ", tostring(ModifiedProperties)),
          MailboxOwner=MailboxOwnerUPN, WorkResult=ResultStatus,
          WorkAuditId=OfficeId, WorkTenant=OrganizationId,
          WorkApp=tostring(AppAccessContext.ClientAppId),
          WorkTargetType=TargetUserOrGroupType, WorkTargetName=TargetUserOrGroupName,
          WorkLabel=SensitivityLabelId, WorkSite=Site_,
          WorkResourcePath=Site_Url;
let EligibleWork = WorkloadAudit | where Operation in~ ("FileDeleted","FileModified","FileRecycled","FileRenamed","FolderDeleted");
let GraphHits = materialize(Success | where IsFiles and RequestMethod in~ ("PATCH","PUT","DELETE") and Path matches regex @"(/items/[^/]+|/root|/lists/[^/]+/items/[^/]+)(/|$)");
let Evidence = GraphHits
| where isnotempty(SignInActivityId)
| join kind=inner EligibleWork on $left.SignInActivityId==$right.WorkToken
| where (isempty(WorkTenant) or isempty(AadTenantId) or WorkTenant =~ AadTenantId) and abs(datetime_diff("minute",TimeGenerated,WorkTime))<=60
| summarize WorkAuditIds=make_set(WorkAuditId,50),WorkOperations=make_set(Operation,30),LatestWorkTime=max(WorkTime) by AadTenantId,RequestId;
GraphHits
| join kind=leftouter Evidence on AadTenantId,RequestId
| extend HasWorkloadEvidence=isnotnull(LatestWorkTime)
| summarize Requests=dcount(RequestId), MatchedGraphRequests=dcountif(RequestId,HasWorkloadEvidence), arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId,Bucket=bin(TimeGenerated,1h)
| where Requests>=50
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG68.kql).

<a id="mg69"></a>
#### MG69 — Cross-site collection

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Collection; T1530 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [OfficeActivity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity).
- **Evidence and correlation confidence:** Exact token; workload association, not exact file/transaction.
- **Detection rationale:** Match the successful Graph resource request to relevant Microsoft 365 audit operations by exact token and time. Require 10 SiteCount in one hour.
- **Tuning / false positives / coverage:** DLP, search, compliance and backup integrations may span many sites.
- **Analyst investigation:** Inspect site set, labels and app authorization; audit token is broader than one request.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG69.json) · [Detection KQL](queries/MG69.kql) · [Full native authentication correlation KQL](correlations/MG69.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let WorkloadAudit = OfficeActivity
| where TimeGenerated >= ago(1d)
| where isempty(ResultStatus) or ResultStatus in~ ("Succeeded","Success","True","PartiallySucceeded")
| extend WorkToken=tostring(AppAccessContext.UniqueTokenId),
         WorkSession=tostring(AppAccessContext.AADSessionId)
| where isnotempty(WorkToken)
| project WorkToken, WorkSession, WorkTime=TimeGenerated, Operation,
          Workload=OfficeWorkload, WorkUser=UserId, WorkObject=OfficeObjectId,
          WorkDetails=strcat(tostring(Parameters), " ", tostring(OperationProperties), " ", tostring(ModifiedProperties)),
          MailboxOwner=MailboxOwnerUPN, WorkResult=ResultStatus,
          WorkAuditId=OfficeId, WorkTenant=OrganizationId,
          WorkApp=tostring(AppAccessContext.ClientAppId),
          WorkTargetType=TargetUserOrGroupType, WorkTargetName=TargetUserOrGroupName,
          WorkLabel=SensitivityLabelId, WorkSite=Site_,
          WorkResourcePath=Site_Url;
let Relevant = WorkloadAudit | where Operation in~ ("FileAccessed","FileDownloaded","FileSyncDownloadedFull") ;
Success
| where RequestMethod =~ "GET" and IsFiles
| where isnotempty(SignInActivityId)
| join kind=inner Relevant on $left.SignInActivityId == $right.WorkToken
| where (isempty(WorkTenant) or isempty(AadTenantId) or WorkTenant =~ AadTenantId) and abs(datetime_diff("minute", TimeGenerated, WorkTime)) <= 60
| summarize SiteCount=dcountif(WorkSite,isnotempty(WorkSite)), WorkOperations=make_set(Operation,20), Sites=make_set(WorkSite,50), arg_max(TimeGenerated, *) by AadTenantId, ActorKey, AppId, Bucket=bin(TimeGenerated, 1h)
| where SiteCount >= 10
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG69.kql).

<a id="mg70"></a>
#### MG70 — Teams chat or channel message collection

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Collection; T1213 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [OfficeActivity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity).
- **Evidence and correlation confidence:** Graph request signal; exact token workload enrichment when present.
- **Detection rationale:** Detect 50+ Teams message retrieval/list requests per actor/app in an hour; attach token-related Teams audit where recorded.
- **Tuning / false positives / coverage:** Teams audit operation coverage varies; verify event names in your tenant. API reads are primary evidence.
- **Analyst investigation:** Review target chat/channel IDs and the associated Teams audit if available.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG70.json) · [Detection KQL](queries/MG70.kql) · [Full native authentication correlation KQL](correlations/MG70.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let WorkloadAudit = OfficeActivity
| where TimeGenerated >= ago(1d)
| where isempty(ResultStatus) or ResultStatus in~ ("Succeeded","Success","True","PartiallySucceeded")
| extend WorkToken=tostring(AppAccessContext.UniqueTokenId),
         WorkSession=tostring(AppAccessContext.AADSessionId)
| where isnotempty(WorkToken)
| project WorkToken, WorkSession, WorkTime=TimeGenerated, Operation,
          Workload=OfficeWorkload, WorkUser=UserId, WorkObject=OfficeObjectId,
          WorkDetails=strcat(tostring(Parameters), " ", tostring(OperationProperties), " ", tostring(ModifiedProperties)),
          MailboxOwner=MailboxOwnerUPN, WorkResult=ResultStatus,
          WorkAuditId=OfficeId, WorkTenant=OrganizationId,
          WorkApp=tostring(AppAccessContext.ClientAppId),
          WorkTargetType=TargetUserOrGroupType, WorkTargetName=TargetUserOrGroupName,
          WorkLabel=SensitivityLabelId, WorkSite=Site_,
          WorkResourcePath=Site_Url;
let EligibleWork = WorkloadAudit | where Operation in~ ("MessageRead","MessagesListed","ChatRetrieved","MessageHostedContentRead");
let GraphHits = materialize(Success | where RequestMethod =~ "GET" and IsTeams and Path contains "/messages");
let Evidence = GraphHits
| where isnotempty(SignInActivityId)
| join kind=inner EligibleWork on $left.SignInActivityId==$right.WorkToken
| where (isempty(WorkTenant) or isempty(AadTenantId) or WorkTenant =~ AadTenantId) and abs(datetime_diff("minute",TimeGenerated,WorkTime))<=60
| summarize WorkAuditIds=make_set(WorkAuditId,50),WorkOperations=make_set(Operation,30),LatestWorkTime=max(WorkTime) by AadTenantId,RequestId;
GraphHits
| join kind=leftouter Evidence on AadTenantId,RequestId
| extend HasWorkloadEvidence=isnotnull(LatestWorkTime)
| summarize Requests=dcount(RequestId), MatchedGraphRequests=dcountif(RequestId,HasWorkloadEvidence), arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId,Bucket=bin(TimeGenerated,1h)
| where Requests>=50
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG70.kql).

<a id="mg71"></a>
#### MG71 — Mass Teams message posting

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Persistence; T1098 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [OfficeActivity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity).
- **Evidence and correlation confidence:** Graph request signal; exact token workload enrichment when present.
- **Detection rationale:** Detect 30+ Teams message-posting Graph requests within an hour, independently of audit availability.
- **Tuning / false positives / coverage:** Approved bots and notifications may post frequently; check audit action names.
- **Analyst investigation:** Verify posted message content in approved audit workflow and destination/chat scope.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG71.json) · [Detection KQL](queries/MG71.kql) · [Full native authentication correlation KQL](correlations/MG71.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let WorkloadAudit = OfficeActivity
| where TimeGenerated >= ago(1d)
| where isempty(ResultStatus) or ResultStatus in~ ("Succeeded","Success","True","PartiallySucceeded")
| extend WorkToken=tostring(AppAccessContext.UniqueTokenId),
         WorkSession=tostring(AppAccessContext.AADSessionId)
| where isnotempty(WorkToken)
| project WorkToken, WorkSession, WorkTime=TimeGenerated, Operation,
          Workload=OfficeWorkload, WorkUser=UserId, WorkObject=OfficeObjectId,
          WorkDetails=strcat(tostring(Parameters), " ", tostring(OperationProperties), " ", tostring(ModifiedProperties)),
          MailboxOwner=MailboxOwnerUPN, WorkResult=ResultStatus,
          WorkAuditId=OfficeId, WorkTenant=OrganizationId,
          WorkApp=tostring(AppAccessContext.ClientAppId),
          WorkTargetType=TargetUserOrGroupType, WorkTargetName=TargetUserOrGroupName,
          WorkLabel=SensitivityLabelId, WorkSite=Site_,
          WorkResourcePath=Site_Url;
let EligibleWork = WorkloadAudit | where Operation =~ "MessageSent";
let GraphHits = materialize(Success | where RequestMethod =~ "POST" and IsTeams and Path contains "/messages");
let Evidence = GraphHits
| where isnotempty(SignInActivityId)
| join kind=inner EligibleWork on $left.SignInActivityId==$right.WorkToken
| where (isempty(WorkTenant) or isempty(AadTenantId) or WorkTenant =~ AadTenantId) and abs(datetime_diff("minute",TimeGenerated,WorkTime))<=60
| summarize WorkAuditIds=make_set(WorkAuditId,50),WorkOperations=make_set(Operation,30),LatestWorkTime=max(WorkTime) by AadTenantId,RequestId;
GraphHits
| join kind=leftouter Evidence on AadTenantId,RequestId
| extend HasWorkloadEvidence=isnotnull(LatestWorkTime)
| summarize Requests=dcount(RequestId), MatchedGraphRequests=dcountif(RequestId,HasWorkloadEvidence), arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId,Bucket=bin(TimeGenerated,1h)
| where Requests>=30
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG71.kql).

<a id="mg72"></a>
#### MG72 — Unexpected Teams membership or app installation changes

- **Severity / schedule:** Medium | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Persistence; T1098 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [OfficeActivity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity).
- **Evidence and correlation confidence:** Graph request signal; exact token workload enrichment when present.
- **Detection rationale:** Detect Graph Teams membership/app installation changes; attach audit evidence where available.
- **Tuning / false positives / coverage:** Teams provisioning may be routine. Verify supported audit operation names.
- **Analyst investigation:** Review target team, membership/integration changes and change authorization.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG72.json) · [Detection KQL](queries/MG72.kql) · [Full native authentication correlation KQL](correlations/MG72.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let WorkloadAudit = OfficeActivity
| where TimeGenerated >= ago(1d)
| where isempty(ResultStatus) or ResultStatus in~ ("Succeeded","Success","True","PartiallySucceeded")
| extend WorkToken=tostring(AppAccessContext.UniqueTokenId),
         WorkSession=tostring(AppAccessContext.AADSessionId)
| where isnotempty(WorkToken)
| project WorkToken, WorkSession, WorkTime=TimeGenerated, Operation,
          Workload=OfficeWorkload, WorkUser=UserId, WorkObject=OfficeObjectId,
          WorkDetails=strcat(tostring(Parameters), " ", tostring(OperationProperties), " ", tostring(ModifiedProperties)),
          MailboxOwner=MailboxOwnerUPN, WorkResult=ResultStatus,
          WorkAuditId=OfficeId, WorkTenant=OrganizationId,
          WorkApp=tostring(AppAccessContext.ClientAppId),
          WorkTargetType=TargetUserOrGroupType, WorkTargetName=TargetUserOrGroupName,
          WorkLabel=SensitivityLabelId, WorkSite=Site_,
          WorkResourcePath=Site_Url;
let EligibleWork = WorkloadAudit | where Operation in~ ("MemberAdded","MemberRemoved","MemberRoleChanged","AppInstalled","AppUninstalled","AppUpgraded");
let GraphHits = materialize(Success | where IsWrite and IsTeams and (Path contains "/members" or Path contains "/installedapps"));
let Evidence = GraphHits
| where isnotempty(SignInActivityId)
| join kind=inner EligibleWork on $left.SignInActivityId==$right.WorkToken
| where (isempty(WorkTenant) or isempty(AadTenantId) or WorkTenant =~ AadTenantId) and abs(datetime_diff("minute",TimeGenerated,WorkTime))<=60
| summarize WorkAuditIds=make_set(WorkAuditId,50),WorkOperations=make_set(Operation,30),LatestWorkTime=max(WorkTime) by AadTenantId,RequestId;
GraphHits
| join kind=leftouter Evidence on AadTenantId,RequestId
| extend HasWorkloadEvidence=isnotnull(LatestWorkTime)
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG72.kql).

### Defense evasion and anomalies

| ID | Candidate | Severity | Extra detection dependencies |
|---|---|---|---|
| [MG73](#mg73) | Conditional Access policy weakened or changed | High | AuditLogs |
| [MG74](#mg74) | Unusual security alert or incident status modification | High | AlertInfo |
| [MG75](#mg75) | Authentication policy weakened or modified | High | AuditLogs |
| [MG76](#mg76) | Mass directory object deletion | High | AuditLogs |
| [MG77](#mg77) | Unexpected Intune security policy modification | High | IntuneAuditLogs, IdentityInfo |
| [MG78](#mg78) | Unexpected remote device management action | High | IntuneAuditLogs |
| [MG79](#mg79) | Graph privileged changes followed by Azure control-plane writes | High | AzureActivity |
| [MG80](#mg80) | Graph access from a threat-intelligence IP | High | ThreatIntelIndicators |
| [MG81](#mg81) | Authorization failures followed by successful API access | High | Graph only |
| [MG82](#mg82) | Abnormal Graph batch API usage | Medium | Graph only |
| [MG83](#mg83) | Graph API request or response volume spike | Medium | Graph only |
| [MG84](#mg84) | AI application uses a privileged Graph endpoint | High | Watchlist:MGAIApps |
| [MG85](#mg85) | Graph throttling or repeated access failures | Low | Graph only |

<a id="mg73"></a>
#### MG73 — Conditional Access policy weakened or changed

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** DefenseEvasion; T1562 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs).
- **Evidence and correlation confidence:** Actor and time; change evidence.
- **Detection rationale:** Correlate Graph Conditional Access write to nearby policy update/deletion audit by actor; capture state hints for analyst review.
- **Tuning / false positives / coverage:** Differentiate disable, report-only, exclusion and legitimate policy hardening. Inspect modifiedProperties; not all modifications weaken security.
- **Analyst investigation:** Check before/after state, exclusions, requester, approval and subsequent authentication.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG73.json) · [Detection KQL](queries/MG73.kql) · [Full native authentication correlation KQL](correlations/MG73.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let Changes = AuditLogs
| where TimeGenerated >= ago(1d)
| where Result =~ "success" or ResultType =~ "Success"
| mv-expand Target = TargetResources
| extend AuditUser=tostring(InitiatedBy.user.id),
         AuditSP=tostring(InitiatedBy.app.servicePrincipalId),
         AuditApp=tostring(InitiatedBy.app.appId),
         TargetId=tolower(tostring(Target.id)),
         TargetType=tostring(Target.type),
         TargetName=tostring(Target.displayName),
         Modified=tostring(Target.modifiedProperties), ChangedProperties=Target.modifiedProperties
| extend AuditActor=tolower(coalesce(AuditUser,AuditSP,AuditApp))
| project AuditTime=coalesce(ActivityDateTime,TimeGenerated), AuditId=Id, AuditActor,
          AuditUser, AuditSP, AuditApp, TargetId, TargetType,
          TargetName, Modified, ChangedProperties, Action=OperationName;
let Relevant = Changes | where Action in~ ("Update Conditional Access policy","Delete Conditional Access policy","Add Conditional Access policy") ;
Success
| where IsWrite and Path startswith "/identity/conditionalaccess"
| extend GraphActor=tolower(coalesce(UserId,ServicePrincipalId,AppId))
| join kind=inner Relevant on $left.GraphActor == $right.AuditActor
| where abs(datetime_diff("minute", TimeGenerated, AuditTime)) <= 30
| summarize arg_min(AuditTime, *) by RequestId
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG73.kql).

<a id="mg74"></a>
#### MG74 — Unusual security alert or incident status modification

- **Severity / schedule:** High | frequency `PT30M` | query period `P14D` | disabled by default.
- **ATT&CK:** DefenseEvasion; T1562 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AlertInfo](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/alertinfo).
- **Evidence and correlation confidence:** Novel API actor; optional object match.
- **Detection rationale:** Identify successful Graph PATCH of incident/alert resources by an app not previously seen updating security objects; correlate alert context by alert ID or actor/time where applicable.
- **Tuning / false positives / coverage:** Approved SOAR and new security tooling are expected. API alert IDs need not equal Defender AlertId; missing match is not proof.
- **Analyst investigation:** Inspect alert/incident audit history and status, classification or assignment change.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG74.json) · [Detection KQL](queries/MG74.kql) · [Full native authentication correlation KQL](correlations/MG74.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let Known=G(14d)|where Ok and TimeGenerated < ago(3h) and RequestMethod =~ "PATCH" and Family=="security"
| distinct AadTenantId,ActorKey,AppId;
let Alerts=AlertInfo|where TimeGenerated>=ago(1d)|project DefAlertId=AlertId,DefTitle=Title,DefSeverity=Severity,DefAlertTime=TimeGenerated;
Success
| where RequestMethod =~ "PATCH" and Family=="security" and Path matches regex @"^/security/(incidents|alerts|alerts_v2)/[^/]+"
| join kind=leftanti Known on AadTenantId,ActorKey,AppId
| extend SecurityObject=extract(@"(?i)/security/(?:incidents|alerts|alerts_v2)/([^/?]+)",1,RequestUri)
| join kind=leftouter Alerts on $left.SecurityObject == $right.DefAlertId
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG74.kql).

<a id="mg75"></a>
#### MG75 — Authentication policy weakened or modified

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** DefenseEvasion; T1562 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs).
- **Evidence and correlation confidence:** Actor/time and mutation evidence.
- **Detection rationale:** Detect Graph write to authentication/security-defaults policy resources plus matching successful directory policy audit by actor.
- **Tuning / false positives / coverage:** Validate the changed properties and whether security was actually weakened; approved policy rollout can trigger.
- **Analyst investigation:** Compare old/new policy and scope; inspect follow-on sign-in risks.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG75.json) · [Detection KQL](queries/MG75.kql) · [Full native authentication correlation KQL](correlations/MG75.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let Changes = AuditLogs
| where TimeGenerated >= ago(1d)
| where Result =~ "success" or ResultType =~ "Success"
| mv-expand Target = TargetResources
| extend AuditUser=tostring(InitiatedBy.user.id),
         AuditSP=tostring(InitiatedBy.app.servicePrincipalId),
         AuditApp=tostring(InitiatedBy.app.appId),
         TargetId=tolower(tostring(Target.id)),
         TargetType=tostring(Target.type),
         TargetName=tostring(Target.displayName),
         Modified=tostring(Target.modifiedProperties), ChangedProperties=Target.modifiedProperties
| extend AuditActor=tolower(coalesce(AuditUser,AuditSP,AuditApp))
| project AuditTime=coalesce(ActivityDateTime,TimeGenerated), AuditId=Id, AuditActor,
          AuditUser, AuditSP, AuditApp, TargetId, TargetType,
          TargetName, Modified, ChangedProperties, Action=OperationName;
let Relevant = Changes | where Action has_any ("authentication","security defaults","authorization") and Action has_any ("update","delete","set") ;
Success
| where IsWrite and (Path startswith "/policies/authenticationmethodspolicy" or Path startswith "/policies/identitysecuritydefaultsenforcementpolicy" or Path startswith "/policies/authorizationpolicy")
| extend GraphActor=tolower(coalesce(UserId,ServicePrincipalId,AppId))
| join kind=inner Relevant on $left.GraphActor == $right.AuditActor
| where abs(datetime_diff("minute", TimeGenerated, AuditTime)) <= 30
| summarize arg_min(AuditTime, *) by RequestId
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG75.kql).

<a id="mg76"></a>
#### MG76 — Mass directory object deletion

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Impact; T1485 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs).
- **Evidence and correlation confidence:** Graph success plus actor/time audit; not exact per-object matching.
- **Detection rationale:** Detect 10+ successful DELETE requests against distinct user/group/application/service principal paths within 30 minutes, with nearby successful delete audit operation for the same actor.
- **Tuning / false positives / coverage:** Automated offboarding and lifecycle cleanup can be legitimate. Require matched target GUIDs where possible.
- **Analyst investigation:** Check deleted objects, recovery options, requester and automation ticket.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG76.json) · [Detection KQL](queries/MG76.kql) · [Full native authentication correlation KQL](correlations/MG76.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let Changes = AuditLogs
| where TimeGenerated >= ago(1d)
| where Result =~ "success" or ResultType =~ "Success"
| mv-expand Target = TargetResources
| extend AuditUser=tostring(InitiatedBy.user.id),
         AuditSP=tostring(InitiatedBy.app.servicePrincipalId),
         AuditApp=tostring(InitiatedBy.app.appId),
         TargetId=tolower(tostring(Target.id)),
         TargetType=tostring(Target.type),
         TargetName=tostring(Target.displayName),
         Modified=tostring(Target.modifiedProperties), ChangedProperties=Target.modifiedProperties
| extend AuditActor=tolower(coalesce(AuditUser,AuditSP,AuditApp))
| project AuditTime=coalesce(ActivityDateTime,TimeGenerated), AuditId=Id, AuditActor,
          AuditUser, AuditSP, AuditApp, TargetId, TargetType,
          TargetName, Modified, ChangedProperties, Action=OperationName;
let Relevant = Changes | where Action has_any ("delete","remove") ;
Success
| where RequestMethod =~ "DELETE" and Family in ("users","groups","applications","serviceprincipals") and Path matches regex @"^/[^/]+/[^/]+/?$"
| extend GraphActor=tolower(coalesce(UserId,ServicePrincipalId,AppId))
| join kind=inner Relevant on $left.GraphActor == $right.AuditActor
| where abs(datetime_diff("minute", TimeGenerated, AuditTime)) <= 30
| summarize arg_min(AuditTime, *) by RequestId
| summarize DeletedPaths=dcount(Path), Paths=make_set(Path,100),arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId,Bucket=bin(TimeGenerated,30m)
| where DeletedPaths>=10
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG76.kql).

<a id="mg77"></a>
#### MG77 — Unexpected Intune security policy modification

- **Severity / schedule:** High | frequency `PT30M` | query period `P14D` | disabled by default.
- **ATT&CK:** DefenseEvasion; T1562 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [IntuneAuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/intuneauditlogs), [IdentityInfo](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/identityinfo).
- **Evidence and correlation confidence:** Normalized identity plus time; heuristic.
- **Detection rationale:** Match Graph writes to Intune configuration/compliance/security resource families with nearby Intune audit operation; join normalized actor UPN or application ID via IdentityInfo.
- **Tuning / false positives / coverage:** Intune Identity format and operation names vary; adapt using real events and confirm result status.
- **Analyst investigation:** Review affected policy, assignment and device compliance impact.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG77.json) · [Detection KQL](queries/MG77.kql) · [Full native authentication correlation KQL](correlations/MG77.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let Identities = IdentityInfo
| where TimeGenerated >= ago(14d)
| where isnotempty(AccountObjectId)
| summarize arg_max(TimeGenerated, *) by AccountObjectId
| project IdentityId=tolower(AccountObjectId), UPN=tolower(AccountUPN),
          RolesAssigned=tostring(AssignedRoles), BlastRadius;
let Intune=IntuneAuditLogs
| where TimeGenerated>=ago(1d)
| where OperationName has_any ("policy","configuration","compliance","security") and OperationName has_any ("update","create","delete","assign","patch","modify")
| project IntuneTime=TimeGenerated, IntuneActor=tolower(Identity), IntuneAction=OperationName, IntuneProperties=Properties, IntuneResult=ResultType
| where isnotempty(IntuneActor);
Success
| where IsWrite and Family=="devicemanagement" and Path has_any ("deviceconfigurations","devicecompliancepolicies","configurationpolicies","intents")
| join kind=leftouter Identities on $left.UserId == $right.IdentityId
| extend KeyOptions=pack_array(tolower(UserId),tolower(AppId),UPN)
| mv-expand Candidate=KeyOptions
| extend Actor=tolower(tostring(Candidate))
| where isnotempty(Actor)
| join kind=inner Intune on $left.Actor == $right.IntuneActor
| where abs(datetime_diff("minute",TimeGenerated,IntuneTime)) <= 30
| summarize arg_max(IntuneTime,*) by RequestId
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG77.kql).

<a id="mg78"></a>
#### MG78 — Unexpected remote device management action

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** Impact; T1485 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [IntuneAuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/intuneauditlogs).
- **Evidence and correlation confidence:** Exact GUID occurrence and time; confirm property is target device, not unrelated GUID.
- **Detection rationale:** Match managed device GUID in Graph action path to Intune audit property GUID, within 30 minutes even across hour boundaries.
- **Tuning / false positives / coverage:** Validate GUID role and IntuneResult. Sync/restart may be legitimate; HTTP acceptance does not establish execution.
- **Analyst investigation:** Verify target device, requestor and action result; accepted HTTP is not device execution proof.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG78.json) · [Detection KQL](queries/MG78.kql) · [Full native authentication correlation KQL](correlations/MG78.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let Intune=IntuneAuditLogs|where TimeGenerated>=ago(1d)
| where OperationName has_any ("wipe","retire","restart","remote lock","reboot","reset","sync")
| extend AuditDeviceIds=extract_all(@"(?i)([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})",Properties)
| mv-expand AuditDeviceId=AuditDeviceIds
| extend AuditDevice=tolower(tostring(AuditDeviceId))
| project IntuneTime=TimeGenerated,IntuneAction=OperationName,IntuneActor=Identity,IntuneResult=ResultType,AuditDevice
| where isnotempty(AuditDevice);
Success
| where RequestMethod =~ "POST" and Path matches regex @"^/devicemanagement/manageddevices/[^/]+/(wipe|retire|rebootnow|remotelock|resetpasscode|syncdevice|cleanwindowsdevice)(/|$)"
| extend TargetDevice=extract(@"^/devicemanagement/manageddevices/([^/]+)",1,Path)
| join kind=inner Intune on $left.TargetDevice==$right.AuditDevice
| where abs(datetime_diff("minute",TimeGenerated,IntuneTime))<=30
| summarize arg_max(IntuneTime,*) by RequestId
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG78.kql).

<a id="mg79"></a>
#### MG79 — Graph privileged changes followed by Azure control-plane writes

- **Severity / schedule:** High | frequency `PT30M` | query period `P1D` | disabled by default.
- **ATT&CK:** PrivilegeEscalation, Impact; T1098 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [AzureActivity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/azureactivity).
- **Evidence and correlation confidence:** Actor claims/time, not same token.
- **Detection rationale:** Correlate successful Graph permission/credential/role change to a later Azure control-plane write using actor object or app ID extracted from AzureActivity claims.
- **Tuning / false positives / coverage:** Graph and ARM resource tokens differ. Join is entity/time only; Azure operations can be routine and require actual resulting RBAC change confirmation.
- **Analyst investigation:** Inspect Azure authorization/action, target subscription and prior directory change.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG79.json) · [Detection KQL](queries/MG79.kql) · [Full native authentication correlation KQL](correlations/MG79.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let AzureWrites=AzureActivity
| where TimeGenerated>=ago(1d)
| where ActivityStatusValue in~ ("Success","Succeeded") and OperationNameValue has_any ("write","delete","action")
| extend ClaimObj=tolower(coalesce(tostring(Claims_d.oid),tostring(Claims_d["http://schemas.microsoft.com/identity/claims/objectidentifier"]))), ClaimApp=tolower(tostring(Claims_d.appid))
| extend AzureActor=coalesce(ClaimObj,ClaimApp)
| where isnotempty(AzureActor)
| project AzureTime=TimeGenerated,AzureActor,AzureOperation=OperationNameValue,AzureResource=_ResourceId,AzureCaller=Caller;
Success
| where IsWrite and (Path contains "/approleassignments" or Path contains "/addpassword" or Path contains "/addkey" or Path contains "/rolemanagement/directory" or Path contains "/federatedidentitycredentials")
| extend GraphActor=tolower(ActorKey)
| join kind=inner AzureWrites on $left.GraphActor == $right.AzureActor
| where AzureTime between (TimeGenerated .. TimeGenerated + 2h)
| summarize arg_min(AzureTime,*) by RequestId
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG79.kql).

<a id="mg80"></a>
#### MG80 — Graph access from a threat-intelligence IP

- **Severity / schedule:** High | frequency `PT30M` | query period `P14D` | disabled by default.
- **ATT&CK:** InitialAccess; T1078 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [ThreatIntelIndicators](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/threatintelindicators).
- **Evidence and correlation confidence:** Exact IP indicator, reputation inference.
- **Detection rationale:** Match Graph source IP against active, unrevoked, unexpired IP indicators in the current Sentinel threat intelligence table.
- **Tuning / false positives / coverage:** Indicator quality, valid time, shared infrastructure and STIX IP normalization need review; latest indicator may predate 14 days.
- **Analyst investigation:** Check indicator source, confidence and match with sign-in and workload operations.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG80.json) · [Detection KQL](queries/MG80.kql) · [Full native authentication correlation KQL](correlations/MG80.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let Indicators=ThreatIntelIndicators
| where TimeGenerated>=ago(14d)
| summarize arg_max(TimeGenerated,*) by Id
| where IsActive == true and coalesce(Revoked,false)==false and coalesce(IsDeleted,false)==false
| where isnull(ValidFrom) or ValidFrom <= now()
| where isnull(ValidUntil) or ValidUntil > now()
| where ObservableKey in~ ("ipv4-addr:value","ipv6-addr:value")
| project TIIP=trim(@"['\s]",ObservableValue), IndicatorId=Id, IndicatorTags=Tags, ValidUntil
| extend TIKey=coalesce(tostring(parse_ipv6(TIIP)),TIIP)
| where isnotempty(TIKey) and TIIP !contains "/";
Success
| where isnotempty(IPAddress)
| join kind=inner Indicators on $left.NormalizedIP == $right.TIKey
| summarize arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId,IPAddress,IndicatorId
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG80.kql).

<a id="mg81"></a>
#### MG81 — Authorization failures followed by successful API access

- **Severity / schedule:** High | frequency `PT30M` | query period `PT3H` | disabled by default.
- **ATT&CK:** CredentialAccess; T1078 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Entity/IP/resource-time sequence; no token theft assertion.
- **Detection rationale:** For each successful request, find at least ten distinct earlier 401/403 requests from the same actor/app/IP/resource family inside the previous 30 minutes, including adjacent time buckets.
- **Tuning / false positives / coverage:** New deployment retries, expired tokens, least-privilege issues, and rate limits may be common; distinguish 401/403.
- **Analyst investigation:** Verify identity, grant changes, sign-in and succeeding scope/roles.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG81.json) · [Detection KQL](queries/MG81.kql) · [Full native authentication correlation KQL](correlations/MG81.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let Failures=Recent
| where ResponseStatusCode in (401,403) and isnotempty(IPAddress) and isnotempty(Family)
| project AadTenantId,ActorKey,AppId,NormalizedIP,Family,FailureTime=TimeGenerated,FailureId=RequestId
| extend CandidateBucket=pack_array(bin(FailureTime,30m),bin(FailureTime,30m)+30m)
| mv-expand CandidateBucket to typeof(datetime);
Success
| where isnotempty(IPAddress)
| extend CandidateBucket=bin(TimeGenerated,30m)
| join kind=inner Failures on AadTenantId,ActorKey,AppId,NormalizedIP,Family,CandidateBucket
| where FailureTime between (TimeGenerated-30m .. TimeGenerated) and FailureTime < TimeGenerated
| summarize Failures=dcount(FailureId), LastFailure=max(FailureTime), arg_max(TimeGenerated,*) by AadTenantId,RequestId
| where Failures>=10
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG81.kql).

<a id="mg82"></a>
#### MG82 — Abnormal Graph batch API usage

- **Severity / schedule:** Medium | frequency `PT30M` | query period `PT3H` | disabled by default.
- **ATT&CK:** Discovery; T1087 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Behavioral / heuristic.
- **Detection rationale:** Count requests grouped under operation IDs and distinguish large numbers of unique batches or subrequests; alert at 10 multi-request batches or 100 subrequests in 30 minutes.
- **Tuning / false positives / coverage:** SDK batching is normal; verify batch operation IDs and app baseline.
- **Analyst investigation:** Inspect each child request ID and actual resource families; parent batch success can hide child failures.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG82.json) · [Detection KQL](queries/MG82.kql) · [Full native authentication correlation KQL](correlations/MG82.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let Batches=Recent
| where isnotempty(OperationId)
| summarize Subrequests=dcount(RequestId),BatchMarker=countif(Path=="/$batch"),arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId,OperationId,Bucket=bin(TimeGenerated,30m)
| where Subrequests>1 or BatchMarker>0;
Batches
| summarize BatchCount=dcount(OperationId),TotalSubrequests=sum(Subrequests),arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId,Bucket
| where BatchCount>=10 or TotalSubrequests>=100
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG82.kql).

<a id="mg83"></a>
#### MG83 — Graph API request or response volume spike

- **Severity / schedule:** Medium | frequency `PT30M` | query period `P14D` | disabled by default.
- **ATT&CK:** Collection; T1213 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Behavioral / heuristic.
- **Detection rationale:** Compare 3-hour request count and response bytes to historical active 3-hour bucket average; trigger fivefold volume increase with absolute floor.
- **Tuning / false positives / coverage:** Baseline by hourly pattern and workload; API response bytes are not exact exfiltration bytes.
- **Analyst investigation:** Inspect sensitive endpoints and workload logs; distinguish approved batch job from compromise.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG83.json) · [Detection KQL](queries/MG83.kql) · [Full native authentication correlation KQL](correlations/MG83.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let Hist=G(14d)|where Ok and TimeGenerated < bin(ago(3h),3h) and TimeGenerated >= bin(ago(14d),3h)+3h
| summarize N=dcount(RequestId),Bytes=sum(ResponseSizeBytes) by AadTenantId,ActorKey,AppId,Bucket=bin(TimeGenerated,3h)
| summarize AvgN=avg(N),AvgBytes=avg(Bytes),Samples=count() by AadTenantId,ActorKey,AppId|where Samples>=5;
Success
| summarize Requests=dcount(RequestId),ResponseBytes=sum(ResponseSizeBytes),arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId
| join kind=inner Hist on AadTenantId,ActorKey,AppId
| where (Requests>=200 and Requests>=5*AvgN) or (ResponseBytes>=10485760 and ResponseBytes>=5*AvgBytes)
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG83.kql).

<a id="mg84"></a>
#### MG84 — AI application uses a privileged Graph endpoint

- **Severity / schedule:** High | frequency `PT30M` | query period `PT3H` | disabled by default.
- **ATT&CK:** PrivilegeEscalation, Collection; T1098, T1213 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), `Watchlist:MGAIApps`.
- **Evidence and correlation confidence:** Configured app attribution plus behavior.
- **Detection rationale:** Match Graph application ID to configured AI-agent/application inventory and alert when privileged claims accompany a sensitive write or bulk-sensitive read.
- **Tuning / false positives / coverage:** Populate approved and discovered AI client app IDs (not display names). Graph logs do not identify prompts or prove AI provenance.
- **Analyst investigation:** Inspect app owner, grants, requested endpoints and human authorization.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG84.json) · [Detection KQL](queries/MG84.kql) · [Full native authentication correlation KQL](correlations/MG84.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
let AIApps=_GetWatchlist("MGAIApps") | project WatchKey=tolower(tostring(SearchKey)) | where isnotempty(WatchKey) and WatchKey!="00000000-0000-0000-0000-000000000000" | distinct WatchKey;
Success
| where (strcat(Roles," ",Scopes) matches regex @"(?i)(^|[^a-z0-9.])(RoleManagement\.ReadWrite\.Directory|Directory\.ReadWrite\.All|AppRoleAssignment\.ReadWrite\.All|Application\.ReadWrite\.All|Policy\.ReadWrite\.ConditionalAccess|Policy\.ReadWrite\.AuthenticationMethod|UserAuthenticationMethod\.ReadWrite\.All|Mail\.ReadWrite|Mail\.Read|Mail\.Send|Files\.ReadWrite\.All|Files\.Read\.All|Sites\.FullControl\.All|Sites\.ReadWrite\.All|Chat\.Read\.All|ChannelMessage\.Read\.All|Group\.ReadWrite\.All)([^a-z0-9.]|$)")
| where (IsSensitive or Family in ("applications","serviceprincipals","rolemanagement","identity","policies","security","devicemanagement"))
| extend AIKey=tolower(AppId)
| join kind=inner AIApps on $left.AIKey == $right.WatchKey
| summarize Requests=dcount(RequestId),Writes=countif(IsWrite),arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId,Bucket=bin(TimeGenerated,30m)
| where Writes>0 or Requests>=50
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG84.kql).

<a id="mg85"></a>
#### MG85 — Graph throttling or repeated access failures

- **Severity / schedule:** Low | frequency `PT30M` | query period `PT3H` | disabled by default.
- **ATT&CK:** Discovery; T1087 (indicative).
- **Detection dependencies:** [MicrosoftGraphActivityLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs).
- **Evidence and correlation confidence:** Behavioral / heuristic.
- **Detection rationale:** Identify 30+ throttles or 50+ authentication/service failures within 30 minutes per app/actor; correlate with overall request volume.
- **Tuning / false positives / coverage:** Service outages, retry storms and business traffic can trigger; route to app operations unless other compromise signals are present.
- **Analyst investigation:** Check status distribution, affected client, retry behavior and prior baselines.
- **Validation before deployment:** inspect the matched request ID, actor/token and source-specific event; confirm the actual operation and target, test a known benign case and an authorized positive case or representative fixture. Do not enable if the query fails, a dependency is unavailable or the signal cannot be distinguished from expected activity.
- **Deployment / query / correlation:** [ARM JSON](templates/MG85.json) · [Detection KQL](queries/MG85.kql) · [Full native authentication correlation KQL](correlations/MG85.kql).

**Detection and native source correlation KQL**

```kusto
// v1.1 reviewed candidate; assumes one resource tenant in the workspace.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=coalesce(tostring(parse_url(RequestUri).Path), tostring(split(RequestUri,"?")[0]))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
Recent
| summarize Total=dcount(RequestId),Throttles=countif(ResponseStatusCode==429),
    Errors=countif(ResponseStatusCode in (401,403) or ResponseStatusCode>=500),arg_max(TimeGenerated,*)
 by AadTenantId,ActorKey,AppId,Bucket=bin(TimeGenerated,30m)
| where Throttles>=30 or Errors>=50
| extend FailureRate=todouble(Throttles+Errors)/max_of(1.0,todouble(Total))
```

The optional correlation file adds exact-token authentication context to the detection output; for this rule the representative Graph query row carries the source `SignInActivityId`, used for the native join. Token values are case-sensitive. Missing matches are retained and explicitly labelled.

**Full authentication correlation KQL:** [open standalone correlation query](correlations/MG85.kql).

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

### Validation statement

Local checks verify inventory, deterministic IDs, JSON structure, template/query equivalence, dependency declarations, schedules, disabled defaults, lexical balance, documented column contracts for 19 Azure Monitor tables, and synthetic route/permission/regression assertions. These Python tests do not execute KQL. They do not replace Azure ARM validation, Kusto compilation, connector/licensing checks or tenant execution. No live environment was accessed. See validation-report.txt.
