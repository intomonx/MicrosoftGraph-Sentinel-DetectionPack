"""v2.0 additional candidates. Keep existing v1.2 rule GUIDs and queries stable."""
from review_rules import BASE, PERM_REGEX

CATEGORY='Cross-tenant, agent and advanced compromise'
TENANT_AUDIT=r'''let TenantAudit=AuditLogs
| where TimeGenerated >= ago(1d) and (Result =~ "success" or ResultType =~ "Success")
| extend AuditTenant=tolower(AADTenantId), AuditTime=coalesce(ActivityDateTime,TimeGenerated),
    AuditActor=tolower(coalesce(tostring(InitiatedBy.user.id),tostring(InitiatedBy.app.servicePrincipalId),tostring(InitiatedBy.app.appId))),
    AuditAction=OperationName, AuditId=Id
| where isnotempty(AuditTenant) and isnotempty(AuditActor)
| mv-expand Target=TargetResources
| extend ChangedTarget=tolower(tostring(Target.id)), ChangedType=tostring(Target.type), ChangedProperties=Target.modifiedProperties
| project AuditTenant,AuditTime,AuditActor,AuditAction,AuditId,ChangedTarget,ChangedType,ChangedProperties;
'''
def add_extended(rules):
    def add(n,title,logic,body,src=(),tune='',triage='',confidence='Graph request signal; validate actual target and authorisation',period='PT3H',severity='High',tactics=('DefenseEvasion',),tech=('T1562',),extra='',watch=''):
        assert len(rules)+1==n
        rules.append(dict(id=f'MG{n:02}',title=title,category=CATEGORY,severity=severity,
            logic=logic,query=BASE+extra+body.strip()+'\n',sources=list(src),tune=tune,triage=triage,
            confidence=confidence,period=period,freq='PT30M',tactics=list(tactics),techniques=list(tech),watchlist=watch))
    add(86,'Cross-tenant access policy changed',
        'Detect successful cross-tenant access policy mutations, including default and partner settings. This is not proof that trust was weakened.',
        r'''Success
| where IsWrite and Path matches regex @"^/policies/crosstenantaccesspolicy(/|$)"
| extend PolicyArea=extract(@"^/policies/crosstenantaccesspolicy/([^/]+)",1,Path)
| extend GraphCAStatus=ConditionalAccessStatus''',
        tune='Exclude approved partner onboarding and governed access reviews only after verifying target and change ticket.',
        triage='Compare inbound/outbound settings and trust flags in the directory audit event; check tenant IDs.',tech=('T1484',))
    add(87,'External identity provider or domain federation configuration changed',
        'Detect external identity provider and domain federation administration, distinct from cross-tenant policy and app redirect changes.',
        r'''Success
| where IsWrite and (Path matches regex @"^/domains/[^/]+/federationconfiguration(/|$)" or Path matches regex @"^/identity/identityproviders(/|$)")
| extend FederationFamily=iff(Path startswith "/domains/","Domain federation","External identity provider")''',
        tune='Approved federation migrations and IdP configuration are expected; validate actual issuer, keys and trust changes.',
        triage='Review directory audit old/new settings, federation provider ownership and subsequent access.',tactics=('Persistence','DefenseEvasion'),tech=('T1484',))
    add(88,'Conditional Access exclusion added',
        'Require policy-specific Graph write and Entra audit showing new exclusion values for users, groups, roles or applications. Compare actual old and new arrays; generic updates are handled by MG73.',
        r'''let Exclusions=TenantAudit
| where AuditAction =~ "Update Conditional Access policy" and isnotempty(ChangedTarget)
| mv-expand P=ChangedProperties
| extend PropName=tostring(P.displayName), Before=parse_json(tostring(parse_json(tostring(P.oldValue)))), After=parse_json(tostring(parse_json(tostring(P.newValue))))
| extend OldUsers=coalesce(Before.conditions.users.excludeUsers, Before.users.excludeUsers, Before.excludeUsers, iff(PropName =~ "excludeUsers",Before,dynamic(null))),
         NewUsers=coalesce(After.conditions.users.excludeUsers, After.users.excludeUsers, After.excludeUsers, iff(PropName =~ "excludeUsers",After,dynamic(null))),
         OldGroups=coalesce(Before.conditions.users.excludeGroups, Before.users.excludeGroups, Before.excludeGroups, iff(PropName =~ "excludeGroups",Before,dynamic(null))),
         NewGroups=coalesce(After.conditions.users.excludeGroups, After.users.excludeGroups, After.excludeGroups, iff(PropName =~ "excludeGroups",After,dynamic(null))),
         OldRoles=coalesce(Before.conditions.users.excludeRoles, Before.users.excludeRoles, Before.excludeRoles, iff(PropName =~ "excludeRoles",Before,dynamic(null))),
         NewRoles=coalesce(After.conditions.users.excludeRoles, After.users.excludeRoles, After.excludeRoles, iff(PropName =~ "excludeRoles",After,dynamic(null))),
         OldApps=coalesce(Before.conditions.applications.excludeApplications, Before.applications.excludeApplications, Before.excludeApplications, iff(PropName =~ "excludeApplications",Before,dynamic(null))),
         NewApps=coalesce(After.conditions.applications.excludeApplications, After.applications.excludeApplications, After.excludeApplications, iff(PropName =~ "excludeApplications",After,dynamic(null)))
| where isnotnull(Before) and isnotnull(After)
| extend AddedUsers=iff(isnotnull(array_length(NewUsers)) and isnotnull(array_length(OldUsers)),set_difference(NewUsers,OldUsers),dynamic([])), AddedGroups=iff(isnotnull(array_length(NewGroups)) and isnotnull(array_length(OldGroups)),set_difference(NewGroups,OldGroups),dynamic([])),
         AddedRoles=iff(isnotnull(array_length(NewRoles)) and isnotnull(array_length(OldRoles)),set_difference(NewRoles,OldRoles),dynamic([])), AddedApps=iff(isnotnull(array_length(NewApps)) and isnotnull(array_length(OldApps)),set_difference(NewApps,OldApps),dynamic([]))
| where coalesce(array_length(AddedUsers),0)+coalesce(array_length(AddedGroups),0)+coalesce(array_length(AddedRoles),0)+coalesce(array_length(AddedApps),0)>0;
Success
| where RequestMethod =~ "PATCH" and Path matches regex @"^/identity/conditionalaccess/policies/[^/]+$"
| extend PolicyId=extract(@"^/identity/conditionalaccess/policies/([^/]+)$",1,Path), TenantKey=tolower(AadTenantId)
| join kind=inner Exclusions on $left.TenantKey==$right.AuditTenant, $left.ActorKey==$right.AuditActor, $left.PolicyId==$right.ChangedTarget
| where abs(datetime_diff("minute",TimeGenerated,AuditTime))<=30
| summarize arg_max(AuditTime,*) by AadTenantId,RequestId''',
        ('AuditLogs',), 'Confirm audit contains complete old/new JSON; incremental or differently shaped fields may be missed. Exclusions may be approved for break-glass accounts.',
        'Inspect all audit events for the policy, actual new exclusion scope and approval.', 'Exact tenant + actor + policy + time; explicit added exclusion values', 'P1D',extra=TENANT_AUDIT)
    add(89,'Authentication strength policy permits new method combinations',
        'Require mutation to an authentication strength policy with audit old/new method combinations. A newly permitted combination is a change candidate, not necessarily a downgrade.',
        r'''let Methods=TenantAudit
| where isnotempty(ChangedTarget)
| mv-expand P=ChangedProperties
| extend PropName=tostring(P.displayName), Before=parse_json(tostring(parse_json(tostring(P.oldValue)))), After=parse_json(tostring(parse_json(tostring(P.newValue))))
| extend OldMethods=iff(PropName =~ "allowedCombinations",Before,Before.allowedCombinations),
         NewMethods=iff(PropName =~ "allowedCombinations",After,After.allowedCombinations)
| where isnotnull(array_length(OldMethods)) and isnotnull(array_length(NewMethods))
| extend AddedMethods=set_difference(NewMethods,OldMethods)
| where array_length(AddedMethods)>0;
Success
| where RequestMethod =~ "POST" and Path matches regex @"^/policies/authenticationstrengthpolicies/[^/]+/updateallowedcombinations/?$"
| extend PolicyId=extract(@"^/policies/authenticationstrengthpolicies/([^/]+)/updateallowedcombinations",1,Path), TenantKey=tolower(AadTenantId)
| join kind=inner Methods on $left.TenantKey==$right.AuditTenant, $left.ActorKey==$right.AuditActor, $left.PolicyId==$right.ChangedTarget
| where abs(datetime_diff("minute",TimeGenerated,AuditTime))<=30
| summarize arg_max(AuditTime,*) by AadTenantId,RequestId''',
        ('AuditLogs',), 'Compare method combinations against the approved strength policy. Audit representation and completeness require validation.',
        'Confirm whether the new combination actually reduces phishing resistance and which CA policies reference it.', 'Exact tenant + actor + policy + time; explicit method delta','P1D',extra=TENANT_AUDIT)
    add(90,'SharePoint site application permission created or modified',
        'Detect successful permission POST/PATCH scoped to a SharePoint site. Site grant resource may target an app; Graph metadata does not identify recipient or role.',
        r'''Success
| where (RequestMethod =~ "POST" and Path matches regex @"^/sites/[^/]+/permissions/?$") or
        (RequestMethod =~ "PATCH" and Path matches regex @"^/sites/[^/]+/permissions/[^/]+/?$")
| extend SiteId=extract(@"^/sites/([^/]+)/permissions",1,Path)''',
        tune='Expected Sites.Selected administration must be approved. Avoid equating the caller app with the permission recipient.',
        triage='Inspect site permissions, recipient app identity, role and approval; cross-check SharePoint administration audit.',tactics=('Persistence','PrivilegeEscalation'),tech=('T1098',))
    add(91,'Unapproved Graph change notification subscription created',
        'Detect subscription creation by an app ID not listed in reviewed notification-client inventory. Resource and callback URL are in the request body, not Graph metadata.',
        r'''let Approved=_GetWatchlist("MGApprovedSubscriptionApps")
| project ApprovedApp=tolower(tostring(SearchKey))
| where isnotempty(ApprovedApp) and ApprovedApp!="00000000-0000-0000-0000-000000000000" | distinct ApprovedApp;
Success
| where RequestMethod =~ "POST" and Path matches regex @"^/subscriptions/?$" and isnotempty(AppId)
| extend ClientAppKey=tolower(AppId)
| join kind=leftanti Approved on $left.ClientAppKey==$right.ApprovedApp''',
        ('Watchlist:MGApprovedSubscriptionApps',), 'Populate approved notification applications; an empty inventory alerts on every successful subscription creation.',
        'Inspect subscription owner, resource, notification destination and authorization via approved administration tools.', 'Graph subscription creation + reviewed app inventory; no callback or resource proof',watch='MGApprovedSubscriptionApps',tactics=('Collection','Persistence'),tech=('T1119',))
    add(92,'Unfamiliar app modifies or reauthorizes Graph subscriptions',
        'Detect a successful PATCH to a subscription or reauthorization POST from an app absent from its preceding subscription modification history. Does not duplicate initial creation (MG91).',
        r'''let Known=G(14d) | where Ok and TimeGenerated < ago(3h)
| where ((RequestMethod =~ "PATCH" and Path matches regex @"^/subscriptions/[^/]+/?$") or
         (RequestMethod =~ "POST" and Path matches regex @"^/subscriptions/[^/]+/reauthorize/?$"))
| distinct AadTenantId,AppId;
Success
| where ((RequestMethod =~ "PATCH" and Path matches regex @"^/subscriptions/[^/]+/?$") or
         (RequestMethod =~ "POST" and Path matches regex @"^/subscriptions/[^/]+/reauthorize/?$"))
| where isnotempty(AppId)
| join kind=leftanti Known on AadTenantId,AppId
| extend SubscriptionId=extract(@"^/subscriptions/([^/]+)",1,Path)''',
        tune='Many subscriptions renew regularly; 14 days may not cover infrequent workloads. Require an established inventory before escalating.',
        triage='Review subscription ownership, resource and destination; verify expected renewal.',period='P14D',severity='Medium',tactics=('Persistence',),tech=('T1098',))
    add(93,'Unusual Graph delta-query collection',
        'Detect 30 or more successful delta-read requests in an hour by actor/app/resource family when no previous delta reads for that family appear in the older 14-day baseline.',
        r'''let Known=G(14d) | where Ok and TimeGenerated<ago(3h) and RequestMethod =~ "GET"
| where Path matches regex @"(/(microsoft\.graph\.)?delta(\(\))?)(/|$)"
| distinct AadTenantId,ActorKey,AppId,Family;
Success
| where RequestMethod =~ "GET" and Path matches regex @"(/(microsoft\.graph\.)?delta(\(\))?)(/|$)"
| join kind=leftanti Known on AadTenantId,ActorKey,AppId,Family
| summarize DeltaRequests=dcount(RequestId),arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId,Family,Bucket=bin(TimeGenerated,1h)
| where DeltaRequests>=30''',
        tune='Normal synchronization apps use delta queries. Track baseline and approved clients; do not expose opaque delta tokens.',
        triage='Review request family, historical sync jobs and related workload audit; delta reads do not prove collected data.',period='P14D',severity='Medium',tactics=('Collection',),tech=('T1119',))
    add(94,'Emergency access identity uses Microsoft Graph',
        'Alert on any successful Graph request by a configured emergency access user. This watchlist is separate from ordinary priority identities.',
        r'''let Emergency=_GetWatchlist("MGEmergencyAccounts")
| project EmergencyId=tolower(tostring(SearchKey))
| where isnotempty(EmergencyId) and EmergencyId!="00000000-0000-0000-0000-000000000000" | distinct EmergencyId;
Success
| where isnotempty(UserId)
| extend UserKey=tolower(UserId), GraphCAStatus=ConditionalAccessStatus
| join kind=inner Emergency on $left.UserKey==$right.EmergencyId''',
        ('Watchlist:MGEmergencyAccounts',), 'Maintain only emergency user Entra object IDs. Routine tests should be documented, not silently excluded.',
        'Verify emergency access approval, sign-in state, token and action.',watch='MGEmergencyAccounts',tactics=('InitialAccess','PrivilegeEscalation'),tech=('T1078',))
    add(95,'High-impact workload identity uses new network after risk event',
        'Require a successful app-only high-impact Graph request on a new IPv4 /24 or IPv6 /64, established historical SP activity, and a prior active medium/high service principal risk event. Distinct from generic new IP and risk snapshot rules.',
        r'''let Net=(ip:string){case(isnotnull(parse_ipv4(ip)),strcat("v4:",tostring(parse_ipv4_mask(ip,24))),isnotempty(parse_ipv6_mask(ip,64)),strcat("v6:",parse_ipv6_mask(ip,64)),"")};
let Prior=G(14d)
| where Ok and TimeGenerated<ago(3h) and isempty(UserId) and isnotempty(ServicePrincipalId)
| extend Network=Net(IPAddress)
| where isnotempty(Network)
| distinct AadTenantId,ServicePrincipalId,Network;
let Established=Prior | distinct AadTenantId,ServicePrincipalId;
let RiskEvents=AADServicePrincipalRiskEvents
| where TimeGenerated>=ago(7d) and isnotempty(Id)
| summarize arg_max(LastUpdatedDateTime,*) by Id
| where RiskState in~ ("atRisk","confirmedCompromised") and RiskLevel in~ ("medium","high")
| project RiskSP=tolower(ServicePrincipalId),RiskApp=tolower(AppId),RiskTime=ActivityDateTime,RiskType=RiskEventType,RiskId=Id
| where isnotempty(RiskSP) and isnotempty(RiskApp);
Success
| where isempty(UserId) and isnotempty(ServicePrincipalId) and isnotempty(AppId)
| where strcat(Roles," ",Scopes) matches regex @"__PERMS__"
| extend Network=Net(IPAddress), SPKey=tolower(ServicePrincipalId), AppKey=tolower(AppId)
| where isnotempty(Network)
| join kind=inner Established on AadTenantId,ServicePrincipalId
| join kind=leftanti Prior on AadTenantId,ServicePrincipalId,Network
| join kind=inner RiskEvents on $left.SPKey==$right.RiskSP, $left.AppKey==$right.RiskApp
| where RiskTime between (TimeGenerated-1d..TimeGenerated)
| summarize arg_max(RiskTime,*) by AadTenantId,RequestId'''.replace('__PERMS__',PERM_REGEX),
        ('AADServicePrincipalRiskEvents',), 'Cloud egress rotation and risk-event lateness matter. Risk source has workspace TenantId, not a resource tenant; enforce single-resource-tenant boundary.',
        'Check risk type, credential history, network ownership and actual permission usage.','New network + exact SP/app/time risk event; not proof of compromise','P14D',tactics=('CredentialAccess','Collection'),tech=('T1078',))
    add(96,'Deleted application or service principal restored',
        'Detect successful directory deleted-item restore, with corresponding audit confirming that the restored object is an application or service principal. Not credential rotation.',
        r'''let Restores=TenantAudit
| where AuditAction has "restore" and ChangedType in~ ("Application","ServicePrincipal") and isnotempty(ChangedTarget);
Success
| where RequestMethod =~ "POST" and Path matches regex @"^/directory/deleteditems/[^/]+/restore/?$"
| extend RestoredId=extract(@"^/directory/deleteditems/([^/]+)/restore",1,Path), TenantKey=tolower(AadTenantId)
| join kind=inner Restores on $left.TenantKey==$right.AuditTenant,$left.ActorKey==$right.AuditActor,$left.RestoredId==$right.ChangedTarget
| where abs(datetime_diff("minute",TimeGenerated,AuditTime))<=30
| summarize arg_max(AuditTime,*) by AadTenantId,RequestId''',
        ('AuditLogs',),'Restore during recovery may be legitimate; audit type and action names vary.',
        'Confirm restored object, prior deletion, current credentials, owners and grants.','Exact tenant + actor + target ID + restore audit','P1D',extra=TENANT_AUDIT,tactics=('Persistence',),tech=('T1098',))
    add(97,'Graph synchronization job change followed by provisioning',
        'Correlate Graph service principal synchronization job writes with successful provisioning for the same service principal in the following six hours. Anchor on the actual provisioning and request time.',
        r'''let Provisioning=AADProvisioningLogs
| where TimeGenerated>=ago(1d) and ResultType =~ "Success"
| extend P= parse_json(ServicePrincipal)
| extend ProvisionSP=tolower(coalesce(tostring(P.id),tostring(P.objectId))), ProvisionTenant=tolower(AADTenantId)
| where isnotempty(ProvisionSP) and isnotempty(ProvisionTenant)
| project ProvisionSP,ProvisionTenant,ProvisionTime=TimeGenerated,ProvisionId=Id,JobId,ProvisioningAction;
G(1d)
| where Ok and IsWrite and Path matches regex @"^/serviceprincipals/[^/]+/synchronization/(jobs|templates)(/|$)"
| extend SyncSP=extract(@"^/serviceprincipals/([^/]+)/synchronization/",1,Path),TenantKey=tolower(AadTenantId)
| join kind=inner Provisioning on $left.SyncSP==$right.ProvisionSP,$left.TenantKey==$right.ProvisionTenant
| where ProvisionTime>=ago(3h) and ProvisionTime between (TimeGenerated..TimeGenerated+6h)
| summarize ProvisionEvents=dcount(ProvisionId),arg_max(ProvisionTime,*) by AadTenantId,RequestId''',
        ('AADProvisioningLogs',),'Provisioning ServicePrincipal JSON shape is tenant-dependent; verify object ID mapping. Normal provisioning and job lifecycle often trigger.',
        'Review job ID, provisioning targets, configuration delta and admin approval.','Tenant + SP + chronological provisioning, not per-object proof','P1D',tactics=('Persistence','PrivilegeEscalation'),tech=('T1136',))
    add(98,'Entra agent identity or blueprint configuration mutation',
        'Detect typed agent API mutations and Graph writes targeting inventory-verified agent app or service-principal IDs. General AI-client API behavior remains MG84.',
        r'''let AgentInventory=_GetWatchlist("MGAgentIdentities")
| project AgentKey=tolower(tostring(SearchKey))
| where isnotempty(AgentKey) and AgentKey!="00000000-0000-0000-0000-000000000000" | distinct AgentKey;
Success
| where IsWrite and Path matches regex @"^/(applications|serviceprincipals)(/|$)"
| extend ObjectKey=extract(@"^/(?:applications|serviceprincipals)/([^/]+)",1,Path)
| extend TypedAgent=Path matches regex @"^/(applications|serviceprincipals)/microsoft\.graph\.agent(identity|identityblueprint|identityblueprintprincipal)(/|$)"
| join kind=leftouter AgentInventory on $left.ObjectKey==$right.AgentKey
| where TypedAgent or isnotempty(AgentKey)
| extend Attribution=iff(TypedAgent,"Typed agent API","Agent object inventory")''',
        ('Watchlist:MGAgentIdentities',),'Keep application/service principal object IDs (not client IDs) current. Typed creation and inventory-based update are different evidence.',
        'Review agent blueprint, sponsors, owners and permissions; validate agent entity type using authoritative Entra inventory.',watch='MGAgentIdentities',tactics=('Persistence','PrivilegeEscalation'),tech=('T1098',))
    add(99,'Microsoft MCP Server for IT Admins sensitive Graph activity',
        'Monitor the Microsoft-documented MCP client AppId and detect successful sensitive writes or a burst of at least 30 sensitive reads in 30 minutes. Distinct attribution, independent of the generic AI watchlist.',
        r'''Success
| where AppId =~ "e8c77dc2-69b3-43f4-bc51-3213c9d915b4"
| where IsSensitive or Family in ("applications","serviceprincipals","rolemanagement","identity","policies","security","devicemanagement")
| summarize SensitiveWrites=countif(IsWrite),SensitiveReads=countif(RequestMethod =~ "GET"),arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId,Bucket=bin(TimeGenerated,30m)
| where SensitiveWrites>0 or SensitiveReads>=30''',
        tune='Verify Microsoft AppId and deployment cloud; authorized administration can be extensive. Logs do not include prompts, intent or tool arguments.',
        triage='Confirm operator, tool authorization, actual API requests and change ticket.',tactics=('Collection','PrivilegeEscalation'),tech=('T1213',))
    add(100,'Risk event, privileged directory change and sensitive Graph access',
        'Require a medium/high active user risk event, later identity-related Graph write, and subsequent sensitive Graph access by the same user in the same resource tenant. The write stage includes selected administrative routes and excludes POST lookups such as getByIds. Verify actual changes in AuditLogs.',
        r'''let RiskEvents=AADUserRiskEvents
| where TimeGenerated>=ago(7d) and isnotempty(Id)
| summarize arg_max(LastUpdatedDateTime,*) by Id
| where RiskLevel in~ ("medium","high") and RiskState in~ ("atRisk","confirmedCompromised") and isnotempty(UserId)
| project RiskUser=tolower(UserId),RiskTime=ActivityDateTime,RiskId=Id,RiskType=RiskEventType;
let PriorWrite=G(1d)
| where Ok and IsWrite and isnotempty(UserId)
| where (RequestMethod in~ ("PATCH","PUT","DELETE") and Family in ("applications","serviceprincipals","rolemanagement","policies")) or
    (RequestMethod =~ "POST" and Path matches regex @"^/((applications|serviceprincipals)(/[^/]+/(addpassword|addkey|owners/[$]ref|approleassignedto|approleassignments))?|rolemanagement/directory/(roleassignments|roleassignmentschedulerequests|roleeligibilityschedulerequests)|policies/[^/]+)/?$") or
    Path matches regex @"^/identity/conditionalaccess/policies(/[^/]+)?/?$"
| extend UserKey=tolower(UserId)
| project AadTenantId,UserKey,WriteTime=TimeGenerated,WriteId=RequestId,WriteApp=AppId
| join kind=inner RiskEvents on $left.UserKey==$right.RiskUser
| where RiskTime between (WriteTime-1d..WriteTime);
Success
| where isnotempty(UserId) and IsSensitive
| extend UserKey=tolower(UserId)
| join kind=inner PriorWrite on AadTenantId,UserKey
| where WriteTime < TimeGenerated and WriteTime>=TimeGenerated-6h and WriteId!=RequestId
| summarize arg_max(WriteTime,*) by AadTenantId,RequestId''',
        ('AADUserRiskEvents',),'Risk source does not carry resource tenant ID; enforce single tenant. Risk events can be delayed; service operators may act legitimately.',
        'Inspect risk type, privileged mutation target, separate sensitive request and token evidence; do not infer causality from chronology alone.','Same user, tenant of both Graph requests and three-stage time sequence; risk event identity match','P7D',tactics=('PrivilegeEscalation','Collection'),tech=('T1078','T1213'))
    return rules
