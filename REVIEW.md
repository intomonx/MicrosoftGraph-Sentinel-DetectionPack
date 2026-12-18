# Detection pack engineering review

## Version 2.1.0 · 19 December 2026

[Browse every rule and its KQL](docs/COVERAGE.md#matrix) · [Review remaining limitations](docs/COVERAGE.md#residual-coverage-register) · [Check the latest workflow](https://github.com/intomonx/MicrosoftGraph-Sentinel-DetectionPack/actions/workflows/validate.yml)

All 100 scheduled analytics rule IDs are retained. Each has a detection, a standalone sign-in correlation and a disabled ARM template. The sections below record older reviews in chronological order. The following corrections supersede earlier descriptions of query behavior.

| Area | Correction | What still needs confirmation |
|---|---|---|
| Shared route logic | Strip authority, query and fragment, preserve path encoding, normalize leading slash and Graph version. Apply to all 100 detections, their correlations and the two operational classifiers. | Run [synthetic route KQL](checks/routes.kql) and inspect real tenant URI samples. |
| Health and response automation | Compute minutes since last event before evaluating health. Sync standalone, workbook and health ARM queries. Skip playbook comments on partial or empty query responses. | Validate ARM and connector behavior in a test workspace. |
| MG11, MG13–18, MG44, MG48, MG58 | Read 27 hours of preceding evidence under a two-day deployment period to cover three hours of Graph activity. Separate session revocation from unrelated entitlement revocation. | Verify event timing, ingestion delay, token lifetime and reactivation semantics. |
| MG16–17 | Classify each new credential entry independently. Match the credential key and token, reject conflicting app or service principal identifiers. | Tenant-specific modified properties and missing sign-in key IDs limit recall. |
| MG31–32, MG39, MG42 | Separate app grants from principal discovery, include nested delegated grants, scope directory role creation and exclude grant deletion. | Verify assignment targets and PIM context. |
| MG45–47, MG73, MG75–76 | Check object ID or UPN for user changes. Include registered, updated and deleted security info. Restrict policy paths and correlate exact deletion targets. | Actor/time associations alone do not prove a change. |
| MG55, MG59, MG63, MG65, MG68–72 | Restrict inbox rules, message mutations, file changes and Teams posts to relevant routes. Include drive content redirects, chat and channel exports and user app installations. | Redirects cannot establish transfer. Audit or workload evidence may be unavailable. |
| Rule MG100 | Filter the middle stage to selected mutation routes. | Check the actual administrative change in the audit trail. |
| Query accessibility | Add direct links for each rule, a portable Markdown export, 15 hunting variants without optional workload enrichment, and six investigation queries. | Standard ARM queries still need their listed tables. |

The CI analyzer binds queries to 28 Azure Monitor table contracts and six supplementary schema snapshots. Negative controls check that it rejects a syntax error and an unresolved column. The analyzer models the watchlist helper with a string SearchKey. It cannot validate data availability, service-specific limits or behavioral accuracy. No live Azure workspace was used.

## Earlier reviews


Reviewed 2026-12-18. All 85 candidate IDs and deterministic Sentinel analytics-rule GUIDs are retained. The repository's original pack is not a Microsoft-supported solution. This revision audits structure, documented schemas and detection semantics; no live tenant was accessible.

## v1.2 deduplication update

- All 85 IDs, 85 detection KQL files, 85 native correlation KQL files and 85 individual ARM templates are byte-identical to v1.1.
- Exact detection duplicate check: zero groups after stripping whole-line comments and normalizing whitespace. Exact correlation duplicate check: zero groups. Differing predicates may detect the same incident, but none were removed merely because their subjects overlap.
- Consolidated detailed rationale and links into the README. Moved repeated validation instructions and shared enrichment explanation to one section. Removed all copied full per-rule KQL from Markdown; the previous correlation-catalogue path is a short redirect.
- Removed the checked-in aggregate ARM and CSV mirror. `python3 export_pack.py --format all` regenerates both from the individual templates and the canonical JSON inventory. Both exports are validated in memory; `exports/` is ignored. Individual ARM and self-contained correlation KQL intentionally repeat required detection logic, because each must remain independently usable.
- This is repository deduplication, not a live Azure log cleanup or cross-rule alert-suppression change. The existing request-ID normalization/deduplication remains unchanged. Scheduled overlap and complementary signals may still create repeated alerts.

## Original v1 verification scope

| Check | Status | Evidence |
|---|---|---|
| 85 individual scheduled-rule ARM JSON files | Pass (offline) | validate.py |
| 85 complete detection queries and 85 native token enrichment queries | Pass (offline) | validate.py, test_review.py |
| Aggregate ARM and individual query byte-equivalence | Pass (offline) | validate.py |
| Stable IDs, sources, entity/custom-detail names and initial disabled state | Pass (offline) | manifest and validation |
| Published columns for 19 Azure Monitor source tables | Pass (documented schema contracts) | schema-snapshot.json, test_review.py |
| KQL lexical delimiter balance and explicit detection windows vs configured lookback | Pass (offline) | validate.py, test_review.py |
| Synthetic route and permission-boundary regression checks | Pass (Python model, not KQL execution) | test_review.py |
| Tenant KQL parsing/query-service schema and sample result count | **Not run** | live_validate.py supports opt-in read-only testing |
| Azure ARM provider validation/deployment | **Not run** | deploy.py --validate |
| Connector coverage, alert precision, cost, permissions and production enablement | **Not established** | Approved tenant testing required |

Schema data in schema-snapshot.json consists only of published names/types and URLs. Dynamic audit properties, target array ordering, Purview operation names, field population, Azure table access and cloud-specific behavior cannot be assured by that snapshot. Local tests inspect declared source contracts and representative patterns; they are not a substitute for Kusto compiler or behavioral simulation. No Azure credentials were used.

## Material changes

1. Reworked the shared Graph normalizer to preserve original path, classify workload-specific endpoints, normalize IP representation, exclude missing request IDs and deduplicate by resource tenant/request ID. Distinguishes Teams messages from Exchange messages. Each rule retains the original Graph event attributes. Deduplication and optional materialization increase compute; profile before enabling.
2. Consent and high-impact permission rules use explicit client service principal from the grant's modified properties, with visibly labelled typed-position fallback only where necessary. Parse permission values rather than treating every role assignment as high-impact. Actor and target IDs are not interchangeable.
3. Pre-revoke access and post-enable access compare Graph TokenIssuedAt with the most recent relevant state change preceding each request. Revocation grace remains a heuristic and does not imply every prior access token must immediately become invalid.
4. Graph-readable or write-path signals keep the primary Graph detection when workload token records are unavailable. Attached audit evidence is time bounded, same-token and tenant checked when both tenant IDs exist. Workload-only assertions (guest sharing, anonymous links, actual forwarding, labels) still require evidence.
5. Replace the assumed Log Analytics OAuthAppInfo dependency in MG25 with a reviewed native Sentinel watchlist, with Defender-native inventory seed guidance. The fourth watchlist explicitly excludes the example zero GUID, as do existing watchlists.
6. Fix IP indicator validity and exact-IP canonicalization, authorization-failure chronology across bucket boundaries, typed Intune device GUID matching, result-state handling, credential marker/property checks, and active historical baseline bucket boundaries.
7. Set cross-execution incident grouping disabled to avoid merging unrelated actor sets; keep one alert per rule execution and disabled initial state. All query times and frequencies remain initial recommendations. Repeated lookbacks can create duplicates. No automatic deployment or enabling occurs.
8. GitHub truncates root README at 500 KiB. The v1.1 split catalogue was superseded by the v1.2 consolidated README with per-rule KQL links and no copied full rule bodies.

## Individual rule review

Every rule receives shared normalization/deduplication, stable entity output, source contract and local structural checks. The entries below describe the specific detection predicate reviewed and remaining operational caveat. "Retained" means no additional semantic correction was identified during this offline review; it does not mean the query was compiled in Azure.

| ID | Rule-specific review and correction | Remaining coverage caveat |
|---|---|---|
| MG01 | Canonical IP set cardinality per exact token, deduplicated request ID. | Proxy/mobile/distributed app egress, no theft proof. |
| MG02 | Compare normalized caller and issuance IP, prefer actual sign-in creation time. | On-behalf-of and trusted egress, missing first-party sign-ins. |
| MG03 | Use IP geolocation, not Graph serving region; retain country-count logic. | Geo-IP is imperfect; country difference is not impossible-travel proof. |
| MG04 | Canonical IP count plus nonempty user-agent diversity within session. | Session spans legitimate different tokens and clients. |
| MG05 | Retained exact token to successful medium/high-risk user auth join. | Risk events may arrive later; app-only uses separate rules. |
| MG06 | Latest risk update timestamp and nondeleted user state. | Inactive/older snapshot coverage and later remediation. |
| MG07 | Novel IP baseline compares canonical address representation. | Sparse history, network changes, VPNs. |
| MG08 | Retained Entra-device ID bridge to Defender device inventory; use corrected sensitive workload paths. | Device claim absent for some clients; inventory lag. |
| MG09 | Retained phishing click-through user-UPN mapping and six-hour sequencing. | Click verdict/UPN alias coverage; simulation noise. |
| MG10 | Require impacted account evidence instead of any related entity. | Alert titles/roles vary; alert time differs from compromise time. |
| MG11 | Require token issued before revoke/disable; compare latest preceding state; grace period. | CAE/token lifetimes and revocation coverage; not proof of policy bypass. |
| MG12 | Retained established actor/app agent novelty baseline. | Browser and agent version upgrades. |
| MG13 | Parse explicit client service principal from successful consent/grant audit. | Fallback typed grant target requires analyst verification. |
| MG14 | Retained service-principal creation target then data access. | Expected registration and provisioning. |
| MG15 | Resolve client SP, parse admin/tenant-wide hints and app roles; distinct requests. | Confirm actual scope and role binding. |
| MG16 | Restrict new key parser to credential-related modified properties; successful credential-key sign-in and exact token. | Rotation audit shape and key population may vary. |
| MG17 | Same key evidence with certificate marker. | Certificate type markers can vary by audit record. |
| MG18 | Retained successful owner-change target SP and later access. | Application object IDs require authoritative mapping; no conflation. |
| MG19 | Retained historical dormant-app detection. | 14-day window cannot observe monthly schedules. |
| MG20 | Extract individual permission tokens from space/JSON-like claim strings. | Claims not proof of permission use or full inventory. |
| MG21 | Latest workload risk update time and SP identity join; no unsupported IsDeleted column. | Licensed events/snapshot coverage. |
| MG22 | Priority mailbox direct path, normalized UPN/GUID watchlist, mail-only reads. | Alias/opaque target mapping; watchlist upkeep. |
| MG23 | Application-only volume baseline uses complete historical 3-hour buckets. | Missing UserId may not always mean app-only; validate. |
| MG24 | Confirm managed identity successful sign-in exact token and timing; new resource family. | Incomplete historical family/MI data. |
| MG25 | Native Sentinel publisher-risk watchlist with Defender-native inventory seed, not assumed OAuthAppInfo table. | Watchlist needs reviewed app IDs; missing metadata is not proof. |
| MG26 | Retained ClientAuthMethod novelty with documented value classes. | Approved migration and rotation. |
| MG27 | Narrow users directory routes to collection/entity and directory-relation paths. | OData alternative key forms and pagination. |
| MG28 | Narrow groups directory routes to entity/membership/ownership paths. | Group governance and sync jobs. |
| MG29 | Retained directory role/role-management GET count. | PIM/governance inventory expected. |
| MG30 | Retained application registration GET count. | CSPM and asset inventory. |
| MG31 | Retained SP GET count excluding app-role assignments. | Normal app inventory. |
| MG32 | Retained OAuth permission grant enumeration GET count. | Compliance/access review tools. |
| MG33 | Retained appRoleAssignments/appRoleAssignedTo path predicate. | Different resource contexts and normal inventory. |
| MG34 | Retained Conditional Access resource reads. | Admin policy discovery is routine. |
| MG35 | Retained directory and device-management inventory. | Normal Intune/device queries. |
| MG36 | Retained distinct target users for authentication method reads. | UPN/GUID aliases and admin-assisted enrollment. |
| MG37 | Require new actor/app security-read context vs previous 14 days, besides 20 requests. | Newly onboarded SIEM/SOAR. |
| MG38 | Retained multi-resource directory enumeration diversity. | Approved inventory tools. |
| MG39 | Retained role-write actor/time audit correlation, actual audit event time. | Role/target must be reviewed; no precise per-request causality. |
| MG40 | Check exact privileged group path and target watchlist plus actor. | Role-assignable group inventory must be curated. |
| MG41 | Retained PIM request/audit eligibility/activation action. | Legitimate PIM workflow common. |
| MG42 | Parse explicit high-impact permissions and actor/time of successful grant mutation; remove broad role-grant bypass. | GUID-only permission logs need inventory resolution. |
| MG43 | Retained users collection POST plus account creation audit. | Approved lifecycle provisioning. |
| MG44 | Narrow to documented guest invitation/user invite action candidates. | Operation names and target availability; expected guests. |
| MG45 | Limit user password reset candidate to user object/reset endpoint plus audit. | SSPR/helpdesk workflow expected. |
| MG46 | Priority identity watchlist target plus authentication-method audit. | Watchlist must include object IDs; enrollment approved. |
| MG47 | Retained method removal/replacement actor-time audit and Graph write. | Helpdesk migrations and actual property delta. |
| MG48 | Latest preceding enable state with token issued after state change. | Legitimate returning employee; state audit coverage. |
| MG49 | Retained federated credential path and associated audit by actor. | Confirm issuer/subject and app target. |
| MG50 | Retained redirect/federation property audit filter plus actor/time. | Inspect actual old/new values; ordinary app changes. |
| MG51 | Graph mail reads remain detectable with optional token/time workload evidence. | GET counts include listing; actual mail items differ. |
| MG52 | Count distinct mailbox path keys without requiring audit; optional evidence. | GUID/UPN aliases and mailbox context can overcount. |
| MG53 | Keep Graph mail search/filter volume even without MailItemsAccessed. | Search/filter operations often normal. |
| MG54 | Require Exchange mail attachment route, not Teams attachments. | Metadata/listing can differ from content download. |
| MG55 | Inbox-rule Graph mutation is a direct candidate; optional audit. | Rule content not visible in Graph request metadata. |
| MG56 | Require mail rule/mailbox-settings mutation plus forwarding-specific workload properties; remove generic Send match. | Inspect actual destination; avoid claiming confirmed external forwarding. |
| MG57 | Ensure Graph send/reply/forward routes are Exchange; email sender/time evidence. | Shared mailbox/send-as and aliases need mapping. |
| MG58 | Client SP consent plus mail send, optional same-token/time Send audit. | HTTP accepted is not proof of email delivered. |
| MG59 | Mail-only move/delete Graph count plus optional workload audit. | Approved retention, bulk cleanup. |
| MG60 | Mailbox settings Graph write plus optional audit. | Determine actual changed setting. |
| MG61 | Priority mailbox owner via token-linked audit; restrict to mail-relevant reads. | Mailbox audit token and priority UPN coverage. |
| MG62 | Restrict to calendar/contact routes, optional audit. | Calendar synchronization and limited read auditing. |
| MG63 | Site/drive classification; direct API request count, optional file audit. | API listing not actual download. |
| MG64 | Deduplicated response-size threshold, optional file audit. | 50 MiB response volume not file bytes/exfil proof. |
| MG65 | File-read app/actor novelty and explicit workload sensitivity label. | Label sensitivity mapping and audit availability. |
| MG66 | Require actual Guest/Partner target type in sharing audit. | Sharing audit can omit external target; authorized collaboration. |
| MG67 | Require file createLink path and AnonymousLinkCreated audit. | Link scope not present in URI; actual link use separate. |
| MG68 | Restrict candidate item mutations to PATCH/PUT/DELETE, direct count, optional file audit. | Could include list item changes; confirm workload delta. |
| MG69 | Retain distinct audit site count and add set of site IDs. | Shared token can cover many file operations, not exact per-request. |
| MG70 | Teams message read/list classification and documented optional Teams audit. | Teams auditing/license coverage, bulk collection context. |
| MG71 | Teams-specific message POST with optional MessageSent audit. | Legitimate bots and notifications. |
| MG72 | Teams-specific member/app writes with optional audit. | Normal app installation and owner changes. |
| MG73 | Retained CA policy Graph mutation + nearby directory audit; do not assert weakening solely from update. | Verify old/new policy and state. |
| MG74 | Retained new actor/application security modification with optional alert object match. | Incident/alert IDs may differ across surfaces. |
| MG75 | Retained authentication/security-defaults/authorization policy write and audit. | Verify actual property delta and expected protection. |
| MG76 | Retained directory object DELETE only, distinct paths, nearby audit. | Exact deleted object IDs and lifecycle approval need verification. |
| MG77 | Retained Intune security policy write and identity/time audit. | Identity representation/operation/result schema vary. |
| MG78 | Extract GUIDs from Intune properties and join exact device path target; remove same-hour blind spot. | Candidate GUID may represent other property; verify actual target/action result. |
| MG79 | Retained distinct Graph privilege change / subsequent Azure control-plane actor claim match. | Different API tokens, timing association not causality. |
| MG80 | Check explicitly active nonrevoked/nondeleted current indicator, exact IP key and canonical IP; exclude CIDR. | Reputation/shared IP; long-lived indicators older than query history. |
| MG81 | Sequence each successful Graph request by verified earlier status and bounded 30-minute window across bucket boundary. | Normal retries/authorization fixes, same family not exact operation. |
| MG82 | Batch marker counted independently of representative row. | Built-in SDK batching may be routine. |
| MG83 | Active complete 3-hour historical bins vs current 3-hour counts/bytes; request dedup. | Time-of-day and sparse baselines; response bytes proxies. |
| MG84 | Correct workload classification and token permission boundaries; AI app inventory. | Watchlist attribution only; no prompt/content inference. |
| MG85 | Deduplicate request IDs before failure/throttle ratio. | Availability/retry problems, route operational noise appropriately. |

## Run the checks

```bash
python3 build.py && python3 build_coverage.py
python3 workbook/build_workbook.py && python3 playbook/build_playbook.py
python3 validate.py && python3 test_review.py && python3 test_operations.py && python3 test_coverage.py
python3 export_pack.py --format repeat-group
python3 export_pack.py --format without-office
dotnet run --project checks/KqlCheck --configuration Release
python3 live_validate.py --help
```

After confirming the target workspace GUID (customerId), Azure subscription, data permissions and cost, the read-only helper can ask the actual query service for output schema:

```bash
python live_validate.py --workspace-id "$WORKSPACE_CUSTOMER_ID" --subscription "$SUBSCRIPTION" --rule MG01
# Explicit approval to query; not a deployment:
python live_validate.py --workspace-id "$WORKSPACE_CUSTOMER_ID" --subscription "$SUBSCRIPTION" --rule MG01 --execute
# Optional, potentially expensive detection-result count:
python live_validate.py --workspace-id "$WORKSPACE_CUSTOMER_ID" --subscription "$SUBSCRIPTION" --rule MG01 --execute --count
```

Use `--correlation` to validate the native auth enrichment variant. Then use `deploy.py --validate` with explicit resource group/subscription/workspace and only the selected rule. Understand the workload audit matching limitations before enabling.

References: Microsoft's [Graph schema](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs), [linkable identifiers](https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-authentication-track-linkable-identifiers), [role grant reference](https://github.com/Azure/Azure-Sentinel/blob/master/Detections/AuditLogs/ServicePrincipalAssignedAppRoleWithSensitiveAccess.yaml), [Purview sharing auditing](https://learn.microsoft.com/en-us/purview/audit-log-sharing), [ARM schema](https://learn.microsoft.com/en-us/azure/templates/microsoft.securityinsights/2024-03-01/alertrules), [Azure CLI](https://learn.microsoft.com/en-us/cli/azure/monitor/log-analytics#az-monitor-log-analytics-query), [GitHub README limits](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-readmes).

## v2.0 additional review

All earlier IDs and individual detection queries remain stable. Fifteen new rules extend coverage; review the [coverage matrix](docs/COVERAGE.md), [operations guide](docs/OPERATIONS.md), and [native pivots](operations/README.md). The independent candidate list below documents complementary evidence, not live tested results.

| ID | Rule-specific review | Remaining caveat |
|---|---|---|
| MG86 | Cross-tenant policy writes scoped to documented route. | Verify real before/after config. |
| MG87 | External identity provider and federation paths. | Verify trust settings; legitimate maintenance. |
| MG88 | Require explicit newly excluded objects, tenant, policy, actor and time. | Audit JSON can differ or be partial. |
| MG89 | Correct updateAllowedCombinations action; require explicit added methods and target. | New method is not automatically weaker. |
| MG90 | Separate site permission grant/change from sharing links. | Request body does not establish recipient. |
| MG91 | Successful subscription creation outside reviewed inventory. | Subscription resource/callback not logged. |
| MG92 | Subscription modification/reauthorization novelty, not creation. | Sparse or short history. |
| MG93 | Delta read volume with resource-family novelty. | Sync traffic expected. |
| MG94 | Emergency user object ID inventory, any successful Graph call. | Inventory and approved tests. |
| MG95 | Established workload, new network prefix, high-impact claims, prior active risk event. | Single tenant and licensed risk events. |
| MG96 | Restore request and actual app/SP restore audit target. | Audit target shapes vary. |
| MG97 | Tenant and synchronization SP to provisioning event sequence. | ServicePrincipal JSON shape, audit arrival. |
| MG98 | Typed agent API and authoritative agent object inventory. | Agent changes may be legitimate. |
| MG99 | Documented MCP app ID and sensitive behavior. | Prompts and intent not visible. |
| MG100 | User risk, earlier privileged write, later sensitive Graph request. | Correlation is chronology, not causal proof. |

Live KQL compilation and actual Azure deployment remain unverified. New operations include a fail-closed resource-tenant guard, optional same-request incident grouping, explicitly weighted analyst scoring, 30/60/90-day baseline hunting and a deployment-disabled enrichment workflow. Existing rule alert grouping defaults remain unchanged.
