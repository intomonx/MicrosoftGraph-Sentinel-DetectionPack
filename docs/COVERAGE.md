# Detection coverage and residual gaps

All candidate ATT&CK mappings are indicative and require analyst validation; a technique count is not measured coverage percentage. Select a title for the explanation or a direct link for runnable KQL or ARM. Operational pivots are not additional analytics rules.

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

| ID | Use case | KQL and template | Severity | ATT&CK technique(s) | Additional detection dependencies |
|---|---|---|---|---|---|
| MG01 | [Same access token used from multiple IPs](../README.md#mg01) | [Detection](../queries/MG01.kql) · [Correlation](../correlations/MG01.kql) · [ARM](../templates/MG01.json) | High | T1528, T1550 | Graph only |
| MG02 | [Graph IP differs from token issuance IP](../README.md#mg02) | [Detection](../queries/MG02.kql) · [Correlation](../correlations/MG02.kql) · [ARM](../templates/MG02.json) | Medium | T1550 | SigninLogs, AADNonInteractiveUserSignInLogs, AADServicePrincipalSignInLogs, AADManagedIdentitySignInLogs, ADFSSignInLogs |
| MG03 | [Same token observed in multiple countries](../README.md#mg03) | [Detection](../queries/MG03.kql) · [Correlation](../correlations/MG03.kql) · [ARM](../templates/MG03.json) | High | T1550 | Graph only |
| MG04 | [Same session exhibits unusual client characteristics](../README.md#mg04) | [Detection](../queries/MG04.kql) · [Correlation](../correlations/MG04.kql) · [ARM](../templates/MG04.json) | High | T1550 | Graph only |
| MG05 | [Risky sign-in followed by Graph access](../README.md#mg05) | [Detection](../queries/MG05.kql) · [Correlation](../correlations/MG05.kql) · [ARM](../templates/MG05.json) | High | T1078 | SigninLogs, AADNonInteractiveUserSignInLogs |
| MG06 | [Risky user accessing sensitive resources](../README.md#mg06) | [Detection](../queries/MG06.kql) · [Correlation](../correlations/MG06.kql) · [ARM](../templates/MG06.json) | High | T1114, T1213 | AADRiskyUsers |
| MG07 | [New IP address for established actor and app](../README.md#mg07) | [Detection](../queries/MG07.kql) · [Correlation](../correlations/MG07.kql) · [ARM](../templates/MG07.json) | Medium | T1078 | Graph only |
| MG08 | [Unfamiliar device accessing sensitive resources](../README.md#mg08) | [Detection](../queries/MG08.kql) · [Correlation](../correlations/MG08.kql) · [ARM](../templates/MG08.json) | Medium | T1078 | DeviceInfo |
| MG09 | [Phishing click followed by Graph access](../README.md#mg09) | [Detection](../queries/MG09.kql) · [Correlation](../correlations/MG09.kql) · [ARM](../templates/MG09.json) | High | T1566 | IdentityInfo, UrlClickEvents |
| MG10 | [Token theft alert followed by Graph access](../README.md#mg10) | [Detection](../queries/MG10.kql) · [Correlation](../correlations/MG10.kql) · [ARM](../templates/MG10.json) | High | T1528 | AlertInfo, AlertEvidence |
| MG11 | [Pre-revocation token accesses Graph after grace period](../README.md#mg11) | [Detection](../queries/MG11.kql) · [Correlation](../correlations/MG11.kql) · [ARM](../templates/MG11.json) | High | T1078 | AuditLogs |
| MG12 | [New user-agent for established app](../README.md#mg12) | [Detection](../queries/MG12.kql) · [Correlation](../correlations/MG12.kql) · [ARM](../templates/MG12.json) | Medium | T1078 | Graph only |
| MG13 | [New OAuth consent followed by sensitive Graph access](../README.md#mg13) | [Detection](../queries/MG13.kql) · [Correlation](../correlations/MG13.kql) · [ARM](../templates/MG13.json) | High | T1098 | AuditLogs |
| MG14 | [New service principal accesses data](../README.md#mg14) | [Detection](../queries/MG14.kql) · [Correlation](../correlations/MG14.kql) · [ARM](../templates/MG14.json) | High | T1136 | AuditLogs |
| MG15 | [Admin consent followed by high-volume data access](../README.md#mg15) | [Detection](../queries/MG15.kql) · [Correlation](../correlations/MG15.kql) · [ARM](../templates/MG15.json) | High | T1098, T1213 | AuditLogs |
| MG16 | [New application secret used for Graph access](../README.md#mg16) | [Detection](../queries/MG16.kql) · [Correlation](../correlations/MG16.kql) · [ARM](../templates/MG16.json) | High | T1098 | AuditLogs, AADServicePrincipalSignInLogs |
| MG17 | [New application certificate used for Graph access](../README.md#mg17) | [Detection](../queries/MG17.kql) · [Correlation](../correlations/MG17.kql) · [ARM](../templates/MG17.json) | High | T1098 | AuditLogs, AADServicePrincipalSignInLogs |
| MG18 | [Service principal owner change followed by data access](../README.md#mg18) | [Detection](../queries/MG18.kql) · [Correlation](../correlations/MG18.kql) · [ARM](../templates/MG18.json) | High | T1098 | AuditLogs |
| MG19 | [Dormant application resumes activity](../README.md#mg19) | [Detection](../queries/MG19.kql) · [Correlation](../correlations/MG19.kql) · [ARM](../templates/MG19.json) | Medium | T1078 | Graph only |
| MG20 | [New high-impact permission claims for application](../README.md#mg20) | [Detection](../queries/MG20.kql) · [Correlation](../correlations/MG20.kql) · [ARM](../templates/MG20.json) | High | T1098 | Graph only |
| MG21 | [Risky service principal accessing protected data](../README.md#mg21) | [Detection](../queries/MG21.kql) · [Correlation](../correlations/MG21.kql) · [ARM](../templates/MG21.json) | High | T1078 | AADRiskyServicePrincipals |
| MG22 | [Unfamiliar app accesses priority mailbox](../README.md#mg22) | [Detection](../queries/MG22.kql) · [Correlation](../correlations/MG22.kql) · [ARM](../templates/MG22.json) | High | T1114 | Watchlist:MGPriorityIdentities |
| MG23 | [Application-only API call volume spike](../README.md#mg23) | [Detection](../queries/MG23.kql) · [Correlation](../correlations/MG23.kql) · [ARM](../templates/MG23.json) | Medium | T1213 | Graph only |
| MG24 | [Managed identity accesses a new Graph resource family](../README.md#mg24) | [Detection](../queries/MG24.kql) · [Correlation](../correlations/MG24.kql) · [ARM](../templates/MG24.json) | High | T1078 | AADManagedIdentitySignInLogs |
| MG25 | [Publisher-risk application accesses sensitive resources](../README.md#mg25) | [Detection](../queries/MG25.kql) · [Correlation](../correlations/MG25.kql) · [ARM](../templates/MG25.json) | High | T1213 | Watchlist:MGPublisherRiskApps |
| MG26 | [Authentication method change for an established app](../README.md#mg26) | [Detection](../queries/MG26.kql) · [Correlation](../correlations/MG26.kql) · [ARM](../templates/MG26.json) | High | T1078 | Graph only |
| MG27 | [Mass user enumeration](../README.md#mg27) | [Detection](../queries/MG27.kql) · [Correlation](../correlations/MG27.kql) · [ARM](../templates/MG27.json) | Medium | T1087 | Graph only |
| MG28 | [Mass group enumeration](../README.md#mg28) | [Detection](../queries/MG28.kql) · [Correlation](../correlations/MG28.kql) · [ARM](../templates/MG28.json) | Medium | T1069 | Graph only |
| MG29 | [Directory role enumeration](../README.md#mg29) | [Detection](../queries/MG29.kql) · [Correlation](../correlations/MG29.kql) · [ARM](../templates/MG29.json) | Medium | T1069 | Graph only |
| MG30 | [Application registration discovery](../README.md#mg30) | [Detection](../queries/MG30.kql) · [Correlation](../correlations/MG30.kql) · [ARM](../templates/MG30.json) | Medium | T1526 | Graph only |
| MG31 | [Service principal discovery](../README.md#mg31) | [Detection](../queries/MG31.kql) · [Correlation](../correlations/MG31.kql) · [ARM](../templates/MG31.json) | Medium | T1526 | Graph only |
| MG32 | [OAuth grant enumeration](../README.md#mg32) | [Detection](../queries/MG32.kql) · [Correlation](../correlations/MG32.kql) · [ARM](../templates/MG32.json) | Medium | T1526 | Graph only |
| MG33 | [Application role assignment enumeration](../README.md#mg33) | [Detection](../queries/MG33.kql) · [Correlation](../correlations/MG33.kql) · [ARM](../templates/MG33.json) | Medium | T1069 | Graph only |
| MG34 | [Conditional Access policy discovery](../README.md#mg34) | [Detection](../queries/MG34.kql) · [Correlation](../correlations/MG34.kql) · [ARM](../templates/MG34.json) | Medium | T1087 | Graph only |
| MG35 | [Managed or directory device enumeration](../README.md#mg35) | [Detection](../queries/MG35.kql) · [Correlation](../correlations/MG35.kql) · [ARM](../templates/MG35.json) | Medium | T1018 | Graph only |
| MG36 | [Authentication method discovery across users](../README.md#mg36) | [Detection](../queries/MG36.kql) · [Correlation](../correlations/MG36.kql) · [ARM](../templates/MG36.json) | High | T1087 | Graph only |
| MG37 | [Security incident or alert discovery](../README.md#mg37) | [Detection](../queries/MG37.kql) · [Correlation](../correlations/MG37.kql) · [ARM](../templates/MG37.json) | High | T1518 | Graph only |
| MG38 | [Multiple directory resource families enumerated](../README.md#mg38) | [Detection](../queries/MG38.kql) · [Correlation](../correlations/MG38.kql) · [ARM](../templates/MG38.json) | High | T1087, T1069, T1526 | Graph only |
| MG39 | [Privileged directory role assignment](../README.md#mg39) | [Detection](../queries/MG39.kql) · [Correlation](../correlations/MG39.kql) · [ARM](../templates/MG39.json) | High | T1098 | AuditLogs |
| MG40 | [Privileged role-assignable group membership change](../README.md#mg40) | [Detection](../queries/MG40.kql) · [Correlation](../correlations/MG40.kql) · [ARM](../templates/MG40.json) | High | T1098 | AuditLogs, Watchlist:MGPrivilegedGroups |
| MG41 | [Unexpected PIM eligibility or activation](../README.md#mg41) | [Detection](../queries/MG41.kql) · [Correlation](../correlations/MG41.kql) · [ARM](../templates/MG41.json) | High | T1098 | AuditLogs |
| MG42 | [High-impact app permission grant](../README.md#mg42) | [Detection](../queries/MG42.kql) · [Correlation](../correlations/MG42.kql) · [ARM](../templates/MG42.json) | High | T1098 | AuditLogs |
| MG43 | [Unexpected user account creation](../README.md#mg43) | [Detection](../queries/MG43.kql) · [Correlation](../correlations/MG43.kql) · [ARM](../templates/MG43.json) | High | T1136 | AuditLogs |
| MG44 | [Guest invitation followed by sensitive resource access](../README.md#mg44) | [Detection](../queries/MG44.kql) · [Correlation](../correlations/MG44.kql) · [ARM](../templates/MG44.json) | High | T1078 | AuditLogs |
| MG45 | [Unexpected user password or credential reset](../README.md#mg45) | [Detection](../queries/MG45.kql) · [Correlation](../correlations/MG45.kql) · [ARM](../templates/MG45.json) | High | T1098 | AuditLogs |
| MG46 | [MFA method registration for priority identity](../README.md#mg46) | [Detection](../queries/MG46.kql) · [Correlation](../correlations/MG46.kql) · [ARM](../templates/MG46.json) | High | T1098 | AuditLogs, Watchlist:MGPriorityIdentities |
| MG47 | [Authentication method removed or replaced](../README.md#mg47) | [Detection](../queries/MG47.kql) · [Correlation](../correlations/MG47.kql) · [ARM](../templates/MG47.json) | High | T1556 | AuditLogs |
| MG48 | [Re-enabled user performs Graph access](../README.md#mg48) | [Detection](../queries/MG48.kql) · [Correlation](../correlations/MG48.kql) · [ARM](../templates/MG48.json) | High | T1098 | AuditLogs |
| MG49 | [Federated identity credential changed](../README.md#mg49) | [Detection](../queries/MG49.kql) · [Correlation](../correlations/MG49.kql) · [ARM](../templates/MG49.json) | High | T1098 | AuditLogs |
| MG50 | [Application redirect or federation settings changed](../README.md#mg50) | [Detection](../queries/MG50.kql) · [Correlation](../correlations/MG50.kql) · [ARM](../templates/MG50.json) | High | T1556 | AuditLogs |
| MG51 | [Mass mailbox reading](../README.md#mg51) | [Detection](../queries/MG51.kql) · [Correlation](../correlations/MG51.kql) · [ARM](../templates/MG51.json) | High | T1114 | OfficeActivity |
| MG52 | [One app accesses multiple mailboxes](../README.md#mg52) | [Detection](../queries/MG52.kql) · [Correlation](../correlations/MG52.kql) · [ARM](../templates/MG52.json) | High | T1114 | OfficeActivity |
| MG53 | [Unusual mailbox search activity](../README.md#mg53) | [Detection](../queries/MG53.kql) · [Correlation](../correlations/MG53.kql) · [ARM](../templates/MG53.json) | High | T1114 | OfficeActivity |
| MG54 | [High-volume mailbox attachment retrieval](../README.md#mg54) | [Detection](../queries/MG54.kql) · [Correlation](../correlations/MG54.kql) · [ARM](../templates/MG54.json) | High | T1114 | OfficeActivity |
| MG55 | [Unexpected inbox rule creation or modification](../README.md#mg55) | [Detection](../queries/MG55.kql) · [Correlation](../correlations/MG55.kql) · [ARM](../templates/MG55.json) | High | T1114 | OfficeActivity |
| MG56 | [Mailbox forwarding behavior](../README.md#mg56) | [Detection](../queries/MG56.kql) · [Correlation](../correlations/MG56.kql) · [ARM](../templates/MG56.json) | High | T1114 | OfficeActivity |
| MG57 | [Mass email sending with outgoing email evidence](../README.md#mg57) | [Detection](../queries/MG57.kql) · [Correlation](../correlations/MG57.kql) · [ARM](../templates/MG57.json) | High | T1566 | IdentityInfo, EmailEvents |
| MG58 | [Suspicious OAuth consent followed by sending email](../README.md#mg58) | [Detection](../queries/MG58.kql) · [Correlation](../correlations/MG58.kql) · [ARM](../templates/MG58.json) | High | T1098, T1566 | AuditLogs, OfficeActivity |
| MG59 | [Mass message deletion or movement](../README.md#mg59) | [Detection](../queries/MG59.kql) · [Correlation](../correlations/MG59.kql) · [ARM](../templates/MG59.json) | High | T1070 | OfficeActivity |
| MG60 | [Mailbox settings changed unexpectedly](../README.md#mg60) | [Detection](../queries/MG60.kql) · [Correlation](../correlations/MG60.kql) · [ARM](../templates/MG60.json) | High | T1114 | OfficeActivity |
| MG61 | [Priority mailbox access with native workload evidence](../README.md#mg61) | [Detection](../queries/MG61.kql) · [Correlation](../correlations/MG61.kql) · [ARM](../templates/MG61.json) | High | T1114 | OfficeActivity, Watchlist:MGPriorityIdentities |
| MG62 | [Contact or calendar data collection](../README.md#mg62) | [Detection](../queries/MG62.kql) · [Correlation](../correlations/MG62.kql) · [ARM](../templates/MG62.json) | Medium | T1114 | OfficeActivity |
| MG63 | [Mass SharePoint or OneDrive content retrieval](../README.md#mg63) | [Detection](../queries/MG63.kql) · [Correlation](../correlations/MG63.kql) · [ARM](../templates/MG63.json) | High | T1530 | OfficeActivity |
| MG64 | [High file API response volume](../README.md#mg64) | [Detection](../queries/MG64.kql) · [Correlation](../correlations/MG64.kql) · [ARM](../templates/MG64.json) | High | T1530 | OfficeActivity |
| MG65 | [Unfamiliar app accesses sensitivity-labelled files](../README.md#mg65) | [Detection](../queries/MG65.kql) · [Correlation](../correlations/MG65.kql) · [ARM](../templates/MG65.json) | High | T1530 | OfficeActivity |
| MG66 | [External sharing permission changes](../README.md#mg66) | [Detection](../queries/MG66.kql) · [Correlation](../correlations/MG66.kql) · [ARM](../templates/MG66.json) | High | T1565 | OfficeActivity |
| MG67 | [Anonymous sharing link created](../README.md#mg67) | [Detection](../queries/MG67.kql) · [Correlation](../correlations/MG67.kql) · [ARM](../templates/MG67.json) | High | T1565 | OfficeActivity |
| MG68 | [Mass file deletion or modification](../README.md#mg68) | [Detection](../queries/MG68.kql) · [Correlation](../correlations/MG68.kql) · [ARM](../templates/MG68.json) | High | T1565 | OfficeActivity |
| MG69 | [Cross-site collection](../README.md#mg69) | [Detection](../queries/MG69.kql) · [Correlation](../correlations/MG69.kql) · [ARM](../templates/MG69.json) | High | T1530 | OfficeActivity |
| MG70 | [Teams chat or channel message collection](../README.md#mg70) | [Detection](../queries/MG70.kql) · [Correlation](../correlations/MG70.kql) · [ARM](../templates/MG70.json) | High | T1213 | OfficeActivity |
| MG71 | [Mass Teams message posting](../README.md#mg71) | [Detection](../queries/MG71.kql) · [Correlation](../correlations/MG71.kql) · [ARM](../templates/MG71.json) | High | T1098 | OfficeActivity |
| MG72 | [Unexpected Teams membership or app installation changes](../README.md#mg72) | [Detection](../queries/MG72.kql) · [Correlation](../correlations/MG72.kql) · [ARM](../templates/MG72.json) | Medium | T1098 | OfficeActivity |
| MG73 | [Conditional Access policy weakened or changed](../README.md#mg73) | [Detection](../queries/MG73.kql) · [Correlation](../correlations/MG73.kql) · [ARM](../templates/MG73.json) | High | T1562 | AuditLogs |
| MG74 | [Unusual security alert or incident status modification](../README.md#mg74) | [Detection](../queries/MG74.kql) · [Correlation](../correlations/MG74.kql) · [ARM](../templates/MG74.json) | High | T1562 | AlertInfo |
| MG75 | [Authentication policy weakened or modified](../README.md#mg75) | [Detection](../queries/MG75.kql) · [Correlation](../correlations/MG75.kql) · [ARM](../templates/MG75.json) | High | T1562 | AuditLogs |
| MG76 | [Mass directory object deletion](../README.md#mg76) | [Detection](../queries/MG76.kql) · [Correlation](../correlations/MG76.kql) · [ARM](../templates/MG76.json) | High | T1485 | AuditLogs |
| MG77 | [Unexpected Intune security policy modification](../README.md#mg77) | [Detection](../queries/MG77.kql) · [Correlation](../correlations/MG77.kql) · [ARM](../templates/MG77.json) | High | T1562 | IntuneAuditLogs, IdentityInfo |
| MG78 | [Unexpected remote device management action](../README.md#mg78) | [Detection](../queries/MG78.kql) · [Correlation](../correlations/MG78.kql) · [ARM](../templates/MG78.json) | High | T1485 | IntuneAuditLogs |
| MG79 | [Graph privileged changes followed by Azure control-plane writes](../README.md#mg79) | [Detection](../queries/MG79.kql) · [Correlation](../correlations/MG79.kql) · [ARM](../templates/MG79.json) | High | T1098 | AzureActivity |
| MG80 | [Graph access from a threat-intelligence IP](../README.md#mg80) | [Detection](../queries/MG80.kql) · [Correlation](../correlations/MG80.kql) · [ARM](../templates/MG80.json) | High | T1078 | ThreatIntelIndicators |
| MG81 | [Authorization failures followed by successful API access](../README.md#mg81) | [Detection](../queries/MG81.kql) · [Correlation](../correlations/MG81.kql) · [ARM](../templates/MG81.json) | High | T1078 | Graph only |
| MG82 | [Abnormal Graph batch API usage](../README.md#mg82) | [Detection](../queries/MG82.kql) · [Correlation](../correlations/MG82.kql) · [ARM](../templates/MG82.json) | Medium | T1087 | Graph only |
| MG83 | [Graph API request or response volume spike](../README.md#mg83) | [Detection](../queries/MG83.kql) · [Correlation](../correlations/MG83.kql) · [ARM](../templates/MG83.json) | Medium | T1213 | Graph only |
| MG84 | [AI application uses a privileged Graph endpoint](../README.md#mg84) | [Detection](../queries/MG84.kql) · [Correlation](../correlations/MG84.kql) · [ARM](../templates/MG84.json) | High | T1098, T1213 | Watchlist:MGAIApps |
| MG85 | [Graph throttling or repeated access failures](../README.md#mg85) | [Detection](../queries/MG85.kql) · [Correlation](../correlations/MG85.kql) · [ARM](../templates/MG85.json) | Low | T1087 | Graph only |
| MG86 | [Cross-tenant access policy changed](../README.md#mg86) | [Detection](../queries/MG86.kql) · [Correlation](../correlations/MG86.kql) · [ARM](../templates/MG86.json) | High | T1484 | Graph only |
| MG87 | [External identity provider or domain federation configuration changed](../README.md#mg87) | [Detection](../queries/MG87.kql) · [Correlation](../correlations/MG87.kql) · [ARM](../templates/MG87.json) | High | T1484 | Graph only |
| MG88 | [Conditional Access exclusion added](../README.md#mg88) | [Detection](../queries/MG88.kql) · [Correlation](../correlations/MG88.kql) · [ARM](../templates/MG88.json) | High | T1562 | AuditLogs |
| MG89 | [Authentication strength policy permits new method combinations](../README.md#mg89) | [Detection](../queries/MG89.kql) · [Correlation](../correlations/MG89.kql) · [ARM](../templates/MG89.json) | High | T1562 | AuditLogs |
| MG90 | [SharePoint site application permission created or modified](../README.md#mg90) | [Detection](../queries/MG90.kql) · [Correlation](../correlations/MG90.kql) · [ARM](../templates/MG90.json) | High | T1098 | Graph only |
| MG91 | [Unapproved Graph change notification subscription created](../README.md#mg91) | [Detection](../queries/MG91.kql) · [Correlation](../correlations/MG91.kql) · [ARM](../templates/MG91.json) | High | T1119 | Watchlist:MGApprovedSubscriptionApps |
| MG92 | [Unfamiliar app modifies or reauthorizes Graph subscriptions](../README.md#mg92) | [Detection](../queries/MG92.kql) · [Correlation](../correlations/MG92.kql) · [ARM](../templates/MG92.json) | Medium | T1098 | Graph only |
| MG93 | [Unusual Graph delta-query collection](../README.md#mg93) | [Detection](../queries/MG93.kql) · [Correlation](../correlations/MG93.kql) · [ARM](../templates/MG93.json) | Medium | T1119 | Graph only |
| MG94 | [Emergency access identity uses Microsoft Graph](../README.md#mg94) | [Detection](../queries/MG94.kql) · [Correlation](../correlations/MG94.kql) · [ARM](../templates/MG94.json) | High | T1078 | Watchlist:MGEmergencyAccounts |
| MG95 | [High-impact workload identity uses new network after risk event](../README.md#mg95) | [Detection](../queries/MG95.kql) · [Correlation](../correlations/MG95.kql) · [ARM](../templates/MG95.json) | High | T1078 | AADServicePrincipalRiskEvents |
| MG96 | [Deleted application or service principal restored](../README.md#mg96) | [Detection](../queries/MG96.kql) · [Correlation](../correlations/MG96.kql) · [ARM](../templates/MG96.json) | High | T1098 | AuditLogs |
| MG97 | [Graph synchronization job change followed by provisioning](../README.md#mg97) | [Detection](../queries/MG97.kql) · [Correlation](../correlations/MG97.kql) · [ARM](../templates/MG97.json) | High | T1136 | AADProvisioningLogs |
| MG98 | [Entra agent identity or blueprint configuration mutation](../README.md#mg98) | [Detection](../queries/MG98.kql) · [Correlation](../correlations/MG98.kql) · [ARM](../templates/MG98.json) | High | T1098 | Watchlist:MGAgentIdentities |
| MG99 | [Microsoft MCP Server for IT Admins sensitive Graph activity](../README.md#mg99) | [Detection](../queries/MG99.kql) · [Correlation](../correlations/MG99.kql) · [ARM](../templates/MG99.json) | High | T1213 | Graph only |
| MG100 | [Risk event, privileged directory change and sensitive Graph access](../README.md#mg100) | [Detection](../queries/MG100.kql) · [Correlation](../correlations/MG100.kql) · [ARM](../templates/MG100.json) | High | T1078, T1213 | AADUserRiskEvents |

See the [rule catalogue](../README.md#rule-catalogue-and-kql-links) for the explanation and links for each ID.

All standard detections require MicrosoftGraphActivityLogs. The separate correlation query for each rule also needs at least one compatible Entra sign-in table. See the [native source model](../README.md#native-correlation-model), [six focused hunts](../pivots/README.md) and [operational KQL](../operations/README.md).

## Residual coverage register

| Gap | v2.1 action | Status |
|---|---|---|
| Live KQL and ARM validation | Read-only getschema helper; provider validation using deploy helper | Requires authorised tenant |
| Duplicate alerts | Optional same-rule/tenant/representative-request grouping, health and duplicate metrics | Partial; no exactly-once guarantee |
| Multi-tenant data | Fail-closed historical tenant guard; tenant-aware new joins | Single-tenant boundary; not multi-tenant safe |
| Ingestion health | Freshness/lag/null metrics and workbook | Configure tenant-specific health alerts |
| App-specific allowlists | Reviewed watchlists for subscription clients, emergency users and agents; maintain other inventories | Tenant population required |
| 30/60/90-day baselines | Long-history hunting query | Adequate retention and tuning required |
| Risk-based prioritization | Explainable analyst scoring query | Calibration required; static severity retained |
| ATT&CK matrix | Indicative per-rule mapping | Not measured attack coverage |
| CI validation | Kusto.Language syntax and type checks against 34 table schemas | Provider execution still external |
| Workbook/playbook | Optional templates, managed identity; disabled playbook | Provider, permissions and trigger test required |
| Request-body and callback visibility | Require audit or curated inventory; avoid unsupported claims | Intrinsic Graph metadata limitation |
| File content | Include scoped HTTP 302 in MG63, MG65 and MG69 | Follow the workload audit to establish actual transfer |
| Missing OfficeActivity table | Generate 15 optional hunting variants without workload evidence | Six other rules require Office evidence |
| Credential format | Parse individual key descriptions and require credential ID and token match | Unrecognized formats and missing key IDs can cause false negatives |
| Authentication provenance | Compare distinct token fields and trace client retries in [pivot 04](../pivots/04-client-request-trace.kql) | Incomplete token coverage remains possible |
| Audit target resolution | Require matching user ID or UPN for MG45–47 and target IDs for directory deletes | Missing or aliased identifiers can miss real activity |
| Other resource tenants | Never infer remote-tenant activity from local telemetry | Intrinsic visibility limitation |
| Exact downstream operation/result | Use native audit, typed targets, time and token links where populated | Source-dependent |
| Full detection efficacy | Regression fixtures and analyst testing plan | Real tenant test required |

No deployment, role assignment, connector configuration or incident action occurred during development.

