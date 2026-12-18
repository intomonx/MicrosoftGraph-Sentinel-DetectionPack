# Detection coverage and residual gaps

All candidate ATT&CK mappings are indicative and require analyst validation; a technique count is not measured coverage percentage. All rule IDs link to the detailed README. Operational pivots are not additional analytics rules.

## ATT&CK tactics

| Tactic | Candidate count |
|---|---:|
| Collection | 27 |
| CredentialAccess | 8 |
| DefenseEvasion | 8 |
| Discovery | 15 |
| Impact | 7 |
| InitialAccess | 10 |
| Persistence | 25 |
| PrivilegeEscalation | 13 |

## Matrix

| ID | Severity | ATT&CK technique(s) | Additional dependencies |
|---|---|---|---|
| MG01 | High | T1528, T1550 | Graph only |
| MG02 | Medium | T1550 | SigninLogs, AADNonInteractiveUserSignInLogs, AADServicePrincipalSignInLogs, AADManagedIdentitySignInLogs, ADFSSignInLogs |
| MG03 | High | T1550 | Graph only |
| MG04 | High | T1550 | Graph only |
| MG05 | High | T1078 | SigninLogs, AADNonInteractiveUserSignInLogs |
| MG06 | High | T1114, T1213 | AADRiskyUsers |
| MG07 | Medium | T1078 | Graph only |
| MG08 | Medium | T1078 | DeviceInfo |
| MG09 | High | T1566 | IdentityInfo, UrlClickEvents |
| MG10 | High | T1528 | AlertInfo, AlertEvidence |
| MG11 | High | T1078 | AuditLogs |
| MG12 | Medium | T1078 | Graph only |
| MG13 | High | T1098 | AuditLogs |
| MG14 | High | T1136 | AuditLogs |
| MG15 | High | T1098, T1213 | AuditLogs |
| MG16 | High | T1098 | AuditLogs, AADServicePrincipalSignInLogs |
| MG17 | High | T1098 | AuditLogs, AADServicePrincipalSignInLogs |
| MG18 | High | T1098 | AuditLogs |
| MG19 | Medium | T1078 | Graph only |
| MG20 | High | T1098 | Graph only |
| MG21 | High | T1078 | AADRiskyServicePrincipals |
| MG22 | High | T1114 | Watchlist:MGPriorityIdentities |
| MG23 | Medium | T1213 | Graph only |
| MG24 | High | T1078 | AADManagedIdentitySignInLogs |
| MG25 | High | T1213 | Watchlist:MGPublisherRiskApps |
| MG26 | High | T1078 | Graph only |
| MG27 | Medium | T1087 | Graph only |
| MG28 | Medium | T1069 | Graph only |
| MG29 | Medium | T1069 | Graph only |
| MG30 | Medium | T1526 | Graph only |
| MG31 | Medium | T1526 | Graph only |
| MG32 | Medium | T1526 | Graph only |
| MG33 | Medium | T1069 | Graph only |
| MG34 | Medium | T1087 | Graph only |
| MG35 | Medium | T1018 | Graph only |
| MG36 | High | T1087 | Graph only |
| MG37 | High | T1518 | Graph only |
| MG38 | High | T1087, T1069, T1526 | Graph only |
| MG39 | High | T1098 | AuditLogs |
| MG40 | High | T1098 | AuditLogs, Watchlist:MGPrivilegedGroups |
| MG41 | High | T1098 | AuditLogs |
| MG42 | High | T1098 | AuditLogs |
| MG43 | High | T1136 | AuditLogs |
| MG44 | High | T1078 | AuditLogs |
| MG45 | High | T1098 | AuditLogs |
| MG46 | High | T1098 | AuditLogs, Watchlist:MGPriorityIdentities |
| MG47 | High | T1556 | AuditLogs |
| MG48 | High | T1098 | AuditLogs |
| MG49 | High | T1098 | AuditLogs |
| MG50 | High | T1556 | AuditLogs |
| MG51 | High | T1114 | OfficeActivity |
| MG52 | High | T1114 | OfficeActivity |
| MG53 | High | T1114 | OfficeActivity |
| MG54 | High | T1114 | OfficeActivity |
| MG55 | High | T1114 | OfficeActivity |
| MG56 | High | T1114 | OfficeActivity |
| MG57 | High | T1566 | IdentityInfo, EmailEvents |
| MG58 | High | T1098, T1566 | AuditLogs, OfficeActivity |
| MG59 | High | T1070 | OfficeActivity |
| MG60 | High | T1114 | OfficeActivity |
| MG61 | High | T1114 | OfficeActivity, Watchlist:MGPriorityIdentities |
| MG62 | Medium | T1114 | OfficeActivity |
| MG63 | High | T1530 | OfficeActivity |
| MG64 | High | T1530 | OfficeActivity |
| MG65 | High | T1530 | OfficeActivity |
| MG66 | High | T1565 | OfficeActivity |
| MG67 | High | T1565 | OfficeActivity |
| MG68 | High | T1565 | OfficeActivity |
| MG69 | High | T1530 | OfficeActivity |
| MG70 | High | T1213 | OfficeActivity |
| MG71 | High | T1098 | OfficeActivity |
| MG72 | Medium | T1098 | OfficeActivity |
| MG73 | High | T1562 | AuditLogs |
| MG74 | High | T1562 | AlertInfo |
| MG75 | High | T1562 | AuditLogs |
| MG76 | High | T1485 | AuditLogs |
| MG77 | High | T1562 | IntuneAuditLogs, IdentityInfo |
| MG78 | High | T1485 | IntuneAuditLogs |
| MG79 | High | T1098 | AzureActivity |
| MG80 | High | T1078 | ThreatIntelIndicators |
| MG81 | High | T1078 | Graph only |
| MG82 | Medium | T1087 | Graph only |
| MG83 | Medium | T1213 | Graph only |
| MG84 | High | T1098, T1213 | Watchlist:MGAIApps |
| MG85 | Low | T1087 | Graph only |
| MG86 | High | T1484 | Graph only |
| MG87 | High | T1484 | Graph only |
| MG88 | High | T1562 | AuditLogs |
| MG89 | High | T1562 | AuditLogs |
| MG90 | High | T1098 | Graph only |
| MG91 | High | T1119 | Watchlist:MGApprovedSubscriptionApps |
| MG92 | Medium | T1098 | Graph only |
| MG93 | Medium | T1119 | Graph only |
| MG94 | High | T1078 | Watchlist:MGEmergencyAccounts |
| MG95 | High | T1078 | AADServicePrincipalRiskEvents |
| MG96 | High | T1098 | AuditLogs |
| MG97 | High | T1136 | AADProvisioningLogs |
| MG98 | High | T1098 | Watchlist:MGAgentIdentities |
| MG99 | High | T1213 | Graph only |
| MG100 | High | T1078, T1213 | AADUserRiskEvents |

See the [rule catalogue](../README.md#rule-catalogue-and-kql-links) for the explanation and links for each ID.

## Residual coverage register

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

