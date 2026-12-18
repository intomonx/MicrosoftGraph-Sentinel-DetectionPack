"""v1.1 reviewed query corrections applied before build.py writes artifacts.

This module contains original query logic and schema-aware corrections. It is
not a Kusto language engine; tenant-side validation remains mandatory.
"""
import re

OLD_MAIL='(Path contains "/messages" or Path contains "/mailfolders")'
OLD_FILES='(Path contains "/drive" or Path contains "/sites")'
OLD_TEAMS='(Path contains "/chats" or Path contains "/channels")'
OLD_SENSITIVE='(Path contains "/messages" or Path contains "/mailfolders" or Path contains "/drive" or Path contains "/sites" or Path contains "/chats" or Path contains "/channels")'
OLD_PRIV='(Roles has_any ("RoleManagement.ReadWrite.Directory","Directory.ReadWrite.All","AppRoleAssignment.ReadWrite.All","Application.ReadWrite.All","Policy.ReadWrite.ConditionalAccess","Mail.ReadWrite","Files.ReadWrite.All","UserAuthenticationMethod.ReadWrite.All") or Scopes has_any ("RoleManagement.ReadWrite.Directory","Directory.ReadWrite.All","Application.ReadWrite.All","Policy.ReadWrite.ConditionalAccess","UserAuthenticationMethod.ReadWrite.All"))'
HIGH_PERMS=[
 'RoleManagement.ReadWrite.Directory','Directory.ReadWrite.All','AppRoleAssignment.ReadWrite.All',
 'Application.ReadWrite.All','Policy.ReadWrite.ConditionalAccess','Policy.ReadWrite.AuthenticationMethod',
 'UserAuthenticationMethod.ReadWrite.All','Mail.ReadWrite','Mail.Read','Mail.Send','Files.ReadWrite.All','Files.Read.All',
 'Sites.FullControl.All','Sites.ReadWrite.All','Chat.Read.All','ChannelMessage.Read.All','Group.ReadWrite.All'
]
PERM_REGEX=r'(?i)(^|[^a-z0-9.])('+'|'.join(re.escape(x) for x in HIGH_PERMS)+r')([^a-z0-9.]|$)'
BASE=r'''// Graph detection candidate for a single resource tenant.
// Keep RequestUri unchanged as evidence. Path is a normalized classification key.
let G = (Span:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(Span)
    | where isnotempty(RequestId)
    | summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId
    | extend RawPath=strcat("/",trim_start(@"/+",replace_regex(tostring(split(tostring(split(RequestUri,"?")[0]),"#")[0]),@"(?i)^https?://[^/]+","")))
    | extend RawPath=replace_regex(RawPath, @"(?i)^/(v1\.0|beta)(/|$)", "/")
    | extend Path=tolower(RawPath)
    | extend NormalizedIP=coalesce(tostring(parse_ipv6(IPAddress)),IPAddress),
             ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId)),
             Ok=ResponseStatusCode between (200 .. 299),
             IsWrite=RequestMethod in~ ("POST","PATCH","PUT","DELETE"),
             TargetUser=extract(@"^/users/([^/]+)",1,Path),
             Family=extract(@"^/([^/]+)",1,Path),
             IsMail=Path matches regex @"^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)",
             IsFiles=Path matches regex @"^/(drives?|sites)(/|$)|^/shares/[^/]+/driveitem(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)",
             IsTeams=Path matches regex @"^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams|teamwork)(/|$)"
    | extend IsSensitive=IsMail or IsFiles or IsTeams,
             MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
    | where isnotempty(ActorKey)
};
let Recent=G(3h);
let Success=Recent | where Ok;
'''
GRANTS=r'''let GrantAudit = AuditLogs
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
'''
OFFICE_FIELDS=r'''MailboxOwner=MailboxOwnerUPN, WorkResult=ResultStatus,
          WorkAuditId=OfficeId, WorkTenant=OrganizationId,
          WorkApp=tostring(AppAccessContext.ClientAppId),
          WorkTargetType=TargetUserOrGroupType, WorkTargetName=TargetUserOrGroupName,
          WorkLabel=SensitivityLabelId, WorkSite=Site_,
          WorkResourcePath=Site_Url;'''
MAIL_WHERE='RequestMethod =~ "GET" and IsMail and (Path contains "/messages" or Path contains "/mailfolders")'
FILES_WHERE='RequestMethod =~ "GET" and IsFiles'
def review(rules, old_base, audit, office, identity, signins):
    audit=audit.replace('AuditTime=TimeGenerated','AuditTime=coalesce(ActivityDateTime,TimeGenerated)').replace('AuditActor=coalesce(AuditUser,AuditSP,AuditApp)','AuditActor=tolower(coalesce(AuditUser,AuditSP,AuditApp))')
    office=office.replace('tostring(OperationProperties))','tostring(OperationProperties), " ", tostring(ModifiedProperties))').replace('MailboxOwner=MailboxOwnerUPN, WorkResult=ResultStatus;',OFFICE_FIELDS)
    def R(n):return rules[n-1]
    def setq(n,q,logic=None,confidence=None,period=None,src=None,tune=None,title=None):
        r=R(n);r['query']=BASE+q.strip()+'\n'
        for k,v in [('logic',logic),('confidence',confidence),('period',period),('sources',src),('tune',tune),('title',title)]:
            if v is not None:r[k]=v
    # Shared corrections: normalized URL paths, workload classification, duplicate
    # request ID handling, token case preservation, real audit event time.
    for r in rules:
        q=r['query'].replace(old_base,BASE,1)
        q=q.replace(OLD_SENSITIVE,'IsSensitive').replace(OLD_MAIL,'IsMail').replace(OLD_FILES,'IsFiles').replace(OLD_TEAMS,'IsTeams')
        q=q.replace(OLD_PRIV,'(strcat(Roles," ",Scopes) matches regex @"'+PERM_REGEX+'")')
        q=q.replace('AuditTime=TimeGenerated','AuditTime=coalesce(ActivityDateTime,TimeGenerated)')
        q=q.replace('AuditActor=coalesce(AuditUser,AuditSP,AuditApp)','AuditActor=tolower(coalesce(AuditUser,AuditSP,AuditApp))')
        q=q.replace('GraphActor=coalesce(UserId,ServicePrincipalId,AppId)','GraphActor=tolower(coalesce(UserId,ServicePrincipalId,AppId))')
        q=q.replace('tostring(OperationProperties))','tostring(OperationProperties), " ", tostring(ModifiedProperties))')
        q=q.replace('MailboxOwner=MailboxOwnerUPN, WorkResult=ResultStatus, WorkLabel=SensitivityLabelId, WorkSite=Site_;',OFFICE_FIELDS)
        q=q.replace('MailboxOwner=MailboxOwnerUPN, WorkResult=ResultStatus;',OFFICE_FIELDS)
        # Audit matching is exact token where populated and, when both available,
        # same resource tenant. A token match is context, not exact transaction.
        q=q.replace('| where abs(datetime_diff("minute", TimeGenerated, WorkTime)) <= 60','| where (isempty(WorkTenant) or isempty(AadTenantId) or WorkTenant =~ AadTenantId) and abs(datetime_diff("minute", TimeGenerated, WorkTime)) <= 60')
        q=q.replace('| where abs(datetime_diff("minute",TimeGenerated,WorkTime)) <= 60','| where (isempty(WorkTenant) or isempty(AadTenantId) or WorkTenant =~ AadTenantId) and abs(datetime_diff("minute",TimeGenerated,WorkTime)) <= 60')
        r['query']=q
    # 1–12 identity.
    for n in (1,4):
        r=R(n);r['query']=r['query'].replace('dcount(IPAddress)','dcount(NormalizedIP)').replace('IPs=make_set(IPAddress','IPs=make_set(NormalizedIP')
    R(2)['query']=R(2)['query'].replace('AuthTime=TimeGenerated','AuthTime=coalesce(todatetime(column_ifexists("CreatedDateTime",datetime(null))),TimeGenerated)').replace('and IPAddress != AuthIP','and NormalizedIP != coalesce(tostring(parse_ipv6(AuthIP)),AuthIP)')
    # Keep risk snapshot latest state by actual risk update time where available.
    R(6)['query']=R(6)['query'].replace('summarize arg_max(TimeGenerated,*) by Id','extend RiskUpdate=coalesce(RiskLastUpdatedDateTime,TimeGenerated)\n| summarize arg_max(RiskUpdate,*) by Id').replace('| where RiskState in~','| where coalesce(IsDeleted,false)==false\n| where RiskState in~')
    R(7)['query']=R(7)['query'].replace('distinct AadTenantId,ActorKey,AppId,IPAddress','distinct AadTenantId,ActorKey,AppId,NormalizedIP').replace('on AadTenantId,ActorKey,AppId,IPAddress','on AadTenantId,ActorKey,AppId,NormalizedIP')
    R(10)['query']=R(10)['query'].replace('and isnotempty(AccountObjectId)','and isnotempty(AccountObjectId) and EvidenceRole =~ "Impacted"')
    # Determine latest relevant account state and require pre-change token issuance
    # for the revoke/disable rule. An access-token lifetime/CAE distinction matters.
    states=audit+r'''let StateEvents=Changes
| where TargetType =~ "User" and isnotempty(TargetId)
| mv-expand P=iff(coalesce(array_length(ChangedProperties),0)>0,ChangedProperties,dynamic([{}]))
| extend Prop=tostring(P.displayName), NewValue=tolower(tostring(parse_json(tostring(P.newValue))))
| extend StateAction=case(Action contains "Enable account" or (Prop =~ "AccountEnabled" and NewValue has "true"),"Enabled",
    Action contains "Disable account" or (Prop =~ "AccountEnabled" and NewValue has "false"),"Disabled",
    Action in~ ("Revoke all refresh tokens","Revoke sign-in sessions","Revoke all sessions","Update StsRefreshTokenValidFrom Timestamp") or (Prop =~ "StsRefreshTokenValidFrom" and isnotempty(NewValue) and tostring(P.oldValue) != tostring(P.newValue)),"Revoked","Other")
| where StateAction != "Other"
| summarize arg_max(AuditTime,*) by TargetId,AuditId;
'''
    setq(11,states+r'''Success
| where isnotempty(UserId) and isnotnull(TokenIssuedAt)
| join kind=inner StateEvents on $left.UserId == $right.TargetId
| where AuditTime <= TimeGenerated
| summarize arg_max(AuditTime,*) by RequestId
| where StateAction in ("Disabled","Revoked") and TimeGenerated between (AuditTime+60m .. AuditTime+1d) and TokenIssuedAt < AuditTime
''','Detect a successful Graph request using an access token issued before the latest recorded disable/revoke event, after a 60-minute grace period. Suppress if the latest observed state action is re-enable.','User target + time + pre-change token issuance; grace-period heuristic',tune='Account disabling and session revocation have different semantics; confirm token type, CAE support, revocation coverage and later account changes.',title='Pre-revocation token accesses Graph after grace period')
    setq(48,states+r'''Success
| where isnotempty(UserId) and isnotnull(TokenIssuedAt)
| join kind=inner StateEvents on $left.UserId==$right.TargetId
| where AuditTime <= TimeGenerated
| summarize arg_max(AuditTime,*) by RequestId
| where StateAction=="Enabled" and TimeGenerated between (AuditTime .. AuditTime+1d) and TokenIssuedAt >= AuditTime
''','Detect access with a newly issued token after latest recorded re-enable event, rather than matching an old token or a superseded account state.','User target, latest state, token issuance/time')
    for n in (22,61):
        R(n)['query']=R(n)['query'].replace('RequestMethod =~ "GET" and IsMail','RequestMethod =~ "GET" and IsMail and (Path contains "/messages" or Path contains "/mailfolders")')
    # 13/15/42/58 use correct GRANT client object, separate from resource SP.
    def aftergrant(filt, grantcondition='true'):
        return GRANTS+f'''let EligibleGrants=GrantAudit | where {grantcondition};
Success
| where ({filt}) and isnotempty(ServicePrincipalId)
| extend ClientSP=tolower(ServicePrincipalId)
| join kind=inner EligibleGrants on $left.ClientSP == $right.GrantClientId
| where TimeGenerated between (GrantTime .. GrantTime+1d)
| summarize arg_max(GrantTime,*) by RequestId
'''
    setq(13,aftergrant('IsSensitive'),'Identify sensitive successful access by the client service principal explicitly resolved from the preceding consent or grant.','Client SP/time; fallback typed target needs validation',tune='Verify GrantMatchMethod and actual granted client SP; TargetResources[1] is used only for typed grant fallback. Approved onboarding can trigger.')
    setq(15,aftergrant('IsSensitive','GrantIsTenantWide')+r'''| summarize Requests=dcount(RequestId), Bytes=sum(ResponseSizeBytes),arg_max(TimeGenerated,*) by AadTenantId,ServicePrincipalId,AppId,GrantId
| where Requests>=100
''','Match tenant-wide/admin grant or application-role assignment to client-SP sensitive access; require 100 distinct Graph requests.','Resolved client SP + parsed grant/time; admin scope inferred from explicit fields',tune='Validate GrantPermissionText, consent scope and client SP. Tune 100 requests and exclude approved provisioning.')
    setq(42,GRANTS+r'''let HighImpact=GrantAudit
| where GrantPermissionText matches regex @"'''+PERM_REGEX+r'''";
Success
| where RequestMethod in~ ("POST","PATCH") and (Path contains "/approleassignments" or Path contains "/approleassignedto" or Family=="oauth2permissiongrants")
| join kind=inner HighImpact on $left.ActorKey==$right.GrantActor
| where abs(datetime_diff("minute",TimeGenerated,GrantTime))<=30
| summarize arg_max(GrantTime,*) by RequestId
''','Detect a Graph grant mutation plus successful audit by the same actor containing an explicit high-impact permission value. No unconditional role-assignment branch.','Actor/time plus parsed permission value; validate exact grant target',tune='The maintained permission list is illustrative, not exhaustive. Grant records without resolvable names/client target are not captured; resolve IDs and audit directly.')
    sendf='RequestMethod =~ "POST" and IsMail and Path matches regex @"(/sendmail|/send|/reply|/replyall|/forward)(/|$)"'
    send_grant=aftergrant(sendf)
    grant_prefix,grant_pipeline=send_grant.rsplit(';\n',1)
    setq(58,office+grant_prefix+';\nlet GrantHits=materialize(\n'+grant_pipeline.strip()+'\n);\n'+r'''let Sends=GrantHits
| where isnotempty(SignInActivityId)
| join kind=inner (WorkloadAudit|where Operation in~ ("Send","SendAs","SendOnBehalf")) on $left.SignInActivityId==$right.WorkToken
| where (isempty(WorkTenant) or isempty(AadTenantId) or WorkTenant =~ AadTenantId) and abs(datetime_diff("minute",TimeGenerated,WorkTime))<=60
| summarize RelatedSendAudits=make_set(WorkAuditId,30), LastSendAudit=max(WorkTime) by AadTenantId,RequestId;
GrantHits
| join kind=leftouter Sends on AadTenantId,RequestId
| extend RelatedSendAudit=isnotnull(LastSendAudit)
''','Match email-sending Graph requests by client SP to recent consent; enrich with related token-linked Send audit when available, but do not suppress the Graph signal when workload audit is missing.','Client SP/time + optional token workload context',src=['AuditLogs','OfficeActivity'],tune='Approved mail applications can send after consent; validate client SP, actual delivery and recipient via Exchange audit/message trace.')
    # Credential parsing: require the key property itself and a successful SP sign-in.
    for n in (16,17):
        r=R(n);r['query']=r['query'].replace('| extend NewValue=tostring(M.newValue), OldValue=tostring(M.oldValue)','| extend NewValue=tostring(M.newValue), OldValue=tostring(M.oldValue), PropertyName=tostring(M.displayName)\n| where PropertyName has_any ("KeyDescription","PasswordCredentials","KeyCredentials") or PropertyName contains "credential"')
        r['query']=r['query'].replace('| where TimeGenerated >= ago(1d) and isnotempty(UniqueTokenIdentifier) and isnotempty(ServicePrincipalCredentialKeyId)','| where TimeGenerated >= ago(1d) and isnotempty(UniqueTokenIdentifier) and isnotempty(ServicePrincipalCredentialKeyId)\n| where ResultType in~ ("0","Success")')
    R(20)['query']=R(20)['query'].replace('AllClaims=split(strcat(Roles," ",Scopes)," ")','AllClaims=extract_all(@"([A-Za-z0-9]+(?:[._-][A-Za-z0-9]+)+)",strcat(Roles," ",Scopes))')
    R(21)['query']=R(21)['query'].replace('summarize arg_max(TimeGenerated,*) by Id','extend RiskUpdate=coalesce(RiskLastUpdatedDateTime,TimeGenerated)\n| summarize arg_max(RiskUpdate,*) by Id')
    R(24)['query']=R(24)['query'].replace('| where isnotempty(UniqueTokenIdentifier)','| where isnotempty(UniqueTokenIdentifier) and ResultType in~ ("0","Success")').replace('| join kind=inner MI on $left.SignInActivityId == $right.MIKey','| join kind=inner MI on $left.SignInActivityId == $right.MIKey\n| where TimeGenerated >= MITime-5m')
    # MG25: no general Sentinel OAuthAppInfo table is documented. Use native
    # Sentinel watchlist supplied from authoritative app governance inventory.
    setq(25,r'''let PublisherRisk=_GetWatchlist("MGPublisherRiskApps")
| extend InventoryApp=tolower(tostring(SearchKey))
| where isnotempty(InventoryApp) and InventoryApp!="00000000-0000-0000-0000-000000000000"
| distinct InventoryApp;
Success
| where IsSensitive
| extend InventoryApp=tolower(AppId)
| join kind=inner PublisherRisk on InventoryApp
| summarize arg_max(TimeGenerated,*) by AadTenantId,AppId,ActorKey
''','Correlate sensitive Graph API access with an explicitly maintained inventory of unverified or otherwise risky publisher app IDs. Unknown inventory is not the same as unverified publisher.','Tenant-maintained app inventory + app ID match; validate publisher',period='PT3H',src=['Watchlist:MGPublisherRiskApps'],tune='Populate from reviewed Entra or Defender App governance inventory and refresh it. Missing app inventory does not establish risk. For direct OAuthAppInfo hunting see the Defender appendix.',title='Publisher-risk application accesses sensitive resources')
    R(25)['watchlist']='MGPublisherRiskApps'
    # Directory discovery paths: exclude unrelated mailbox/drive/Teams workloads.
    R(27)['query']=R(27)['query'].replace('Family == "users" and Path !contains "/messages" and Path !contains "/drive" and Path !contains "/calendar"','Family == "users" and Path matches regex @"^/users(/[^/]+(/(memberof|transitivememberof|manager|directreports|ownedobjects))?)?/?$"')
    R(28)['query']=R(28)['query'].replace('Family == "groups" and Path !contains "/drive" and Path !contains "/conversations"','Family == "groups" and Path matches regex @"^/groups(/[^/]+(/(members|transitivemembers|owners|memberof|transitivememberof))?)?/?$"')
    setq(37,r'''let KnownSecurityReaders=G(14d)
| where Ok and TimeGenerated<ago(3h) and RequestMethod =~ "GET" and Family=="security"
| distinct AadTenantId,ActorKey,AppId;
Success
| where RequestMethod =~ "GET" and Family=="security" and Path matches regex @"(/incidents|/alerts|/alerts_v2)(/|$)"
| join kind=leftanti KnownSecurityReaders on AadTenantId,ActorKey,AppId
| summarize Requests=dcount(RequestId),arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId,Bucket=bin(TimeGenerated,30m)
| where Requests>=20
''','Detect at least 20 alert/incident enumeration calls in 30 minutes by an actor/app pair not previously observed reading security APIs during the 14-day baseline.','Resource family and historical novelty',period='P14D')
    # Distinguish PIM and directory role writes; limit invited guest to explicit
    # user invitation audit action instead of any invitation (e.g. sharing).
    R(44)['query']=R(44)['query'].replace('Action has "invite" or Action has "invitation"','Action in~ ("Invite external user","Invite user","Redeem external user invite")')
    # Direct Graph email/file evidence: only require workload evidence for
    # assertions needing workload-only attributes, such as anonymous sharing.
    def addwork(n, filt, ops, threshold=None, metric='dcount(RequestId)',metricname='Requests',more_agg='',tail='',logic=None,stream='Success'):
        relevant=office+f'''let EligibleWork = WorkloadAudit | where {ops};
let GraphHits = materialize({stream} | where {filt});
let Evidence = GraphHits
| where isnotempty(SignInActivityId)
| join kind=inner EligibleWork on $left.SignInActivityId==$right.WorkToken
| where (isempty(WorkTenant) or isempty(AadTenantId) or WorkTenant =~ AadTenantId) and abs(datetime_diff("minute",TimeGenerated,WorkTime))<=60
| summarize WorkAuditIds=make_set(WorkAuditId,50),WorkOperations=make_set(Operation,30),LatestWorkTime=max(WorkTime) by AadTenantId,RequestId;
GraphHits
| join kind=leftouter Evidence on AadTenantId,RequestId
| extend HasWorkloadEvidence=isnotnull(LatestWorkTime)'''
        if threshold is not None:
            relevant+=f'\n| summarize {metricname}={metric}, MatchedGraphRequests=dcountif(RequestId,HasWorkloadEvidence), arg_max(TimeGenerated,*){more_agg} by AadTenantId,ActorKey,AppId,Bucket=bin(TimeGenerated,1h)\n| where {metricname}>={threshold}'
        relevant+='\n'+tail
        setq(n,relevant,logic or 'Detect successful Graph activity in the specified API resource family with the documented count/threshold. Add exact-token, time-bounded workload corroboration without suppressing the underlying Graph signal if no matching record exists.','Graph request signal; exact token workload enrichment when present')
    addwork(51,MAIL_WHERE,'Operation in~ ("MailItemsAccessed","MessageBind","FolderBind")',100,logic='Detect 100 successful Exchange mailbox Graph read requests by actor/app per hour; optionally enrich with mail audit.')
    addwork(52,MAIL_WHERE+' and isnotempty(MailboxKey)','Operation in~ ("MailItemsAccessed","MessageBind","FolderBind")',10,'dcount(MailboxKey)','MailboxCount',', MailboxKeys=make_set(MailboxKey,50)',logic='Detect a caller/app reading at least ten distinct mailbox path identities in an hour; object-ID/UPN aliasing can overcount. Exact token workload evidence is optional.')
    addwork(53,MAIL_WHERE+' and (RequestUri contains "$search" or RequestUri contains "%24search" or RequestUri contains "$filter" or RequestUri contains "%24filter")','Operation in~ ("MailItemsAccessed","MessageBind","FolderBind")',30,logic='Detect 30+ Graph mailbox query/search/filter requests by caller/app within an hour, optionally enrich with Exchange audit.')
    addwork(54,MAIL_WHERE+' and Path contains "/attachments"','Operation in~ ("AttachmentAccess","MailItemsAccessed")',50,logic='Detect 50+ Graph mail attachment retrieval or enumeration requests by actor/app in an hour, optionally enrich with attachment audit.')
    addwork(55,'RequestMethod in~ ("POST","PATCH") and IsMail and Path matches regex @"/messagerules(/[^/]+)?/?$"','Operation in~ ("New-InboxRule","Set-InboxRule","UpdateInboxRules")',logic='Detect successful Graph inbox-rule creation or modification. The audit record is optional evidence; URI alone cannot reveal forwarding or deletion action.')
    # MG56 stays audit-required; only match forwarding configuration or forwarding
    # operation, not broad "Send" records or generic mailbox mutation.
    R(56)['query']=R(56)['query'].replace('IsWrite and (Path contains "/messagerules" or Path contains "/mailboxsettings" or Path contains "/forward")','IsWrite and IsMail and (Path contains "/messagerules" or Path contains "/mailboxsettings")').replace(',"Set-Mailbox","Send")',',"Set-Mailbox")').replace('WorkDetails has_any ("ForwardTo","ForwardAsAttachmentTo","RedirectTo","ForwardingSmtpAddress","ForwardingAddress")','WorkDetails matches regex @"(?i)(ForwardTo|ForwardAsAttachmentTo|RedirectTo|ForwardingSmtpAddress|ForwardingAddress)"')
    R(57)['query']=R(57)['query'].replace('RequestMethod =~ "POST" and Path matches regex','RequestMethod =~ "POST" and IsMail and Path matches regex')
    addwork(59,'IsMail and ((RequestMethod =~ "DELETE" and Path matches regex @"/messages/[^/]+/?$") or (RequestMethod =~ "POST" and Path matches regex @"/messages/[^/]+/(move|permanentdelete)/?$"))','Operation in~ ("Move","MoveToDeletedItems","SoftDelete","HardDelete")',50,logic='Detect 50+ successful Exchange message move/delete requests by actor/app in one hour; optional workload evidence corroborates actual actions.')
    addwork(60,'IsWrite and IsMail and Path contains "/mailboxsettings"','Operation in~ ("Set-Mailbox","Set-MailboxRegionalConfiguration","Set-MailboxAutoReplyConfiguration","UpdateInboxRules")',logic='Detect successful Graph mailbox-settings change with optional Exchange audit; review the setting actually modified.')
    addwork(62,'RequestMethod =~ "GET" and Path matches regex @"^/(me|users/[^/]+)/(contacts|contactfolders|calendar|calendars|calendarview|events)(/|$)"','Operation in~ ("MailItemsAccessed","FolderBind","MessageBind","Create","Update")',100,logic='Detect high-volume Exchange calendar/contact API requests by actor/app in an hour. Office audit is optional context and may not log equivalent read operations.')
    # Files, sharing, Teams.
    # A file content request often succeeds with a redirect to another host.
    # Only the request is visible. Never count redirect bytes as file size.
    content=r'Path matches regex @"^/((drives/[^/]+|drive|(me|users/[^/]+|groups/[^/]+|sites/[^/]+)/drive)/(items/[^/]+|root:/.+:)|shares/[^/]+/driveitem)/content/?$"'
    file_read=f'RequestMethod =~ "GET" and ((Ok and IsFiles) or (ResponseStatusCode == 302 and {content}))'
    addwork(63,file_read,'Operation in~ ("FileAccessed","FileDownloaded","FileSyncDownloadedFull")',100,more_agg=', RedirectRequests=dcountif(RequestId,ResponseStatusCode == 302)',logic='Count 100 site or drive reads per actor and app in one hour. Include HTTP 302 only on recognized driveItem content routes. A redirect records a request and cannot prove download completion. Check file audit for access evidence.',stream='Recent')
    addwork(64,FILES_WHERE,'Operation in~ ("FileAccessed","FileDownloaded","FileSyncDownloadedFull")',52428800,'sum(ResponseSizeBytes)','ResponseBytes',logic='Detect at least 50 MiB of successful Graph response data from drive/site APIs within one hour. Response bytes are not proof of actual downloads; file audit adds optional corroboration.')
    for n in (65,69):
        q=R(n)['query'].replace('Success\n| where '+FILES_WHERE,'Recent\n| where '+file_read)
        if n==65:
            q=q.replace('Ok and TimeGenerated < ago(3h) and '+FILES_WHERE,'TimeGenerated < ago(3h) and '+file_read)
        R(n)['query']=q
        R(n)['logic']+=' Include HTTP 302 on driveItem content routes. A redirect alone cannot establish transfer. Verify the file and time with the token-linked audit evidence.'
    # External guest/partner corroboration from explicit OfficeActivity target type.
    R(66)['query']=R(66)['query'].replace('IsWrite and (Path contains "/invite" or Path contains "/permissions")','IsWrite and IsFiles and (Path contains "/invite" or Path contains "/permissions" or Path contains "/createlink")').replace('Operation in~ ("SharingInvitationCreated","SharingSet","AddedToSecureLink","SharingInvitationAccepted")','Operation in~ ("SharingInvitationCreated","SharingSet","AddedToSecureLink","SharingInvitationAccepted") | where WorkTargetType in~ ("Guest","Partner")')
    R(66)['logic']='Match successful Graph file permission/link mutation by exact token to a sharing audit record explicitly identifying a Guest or Partner target; does not assume every sharing operation is external.'
    R(66)['tune']='External target type may be missing on some sharing records. Review actual recipient, organization and permission; approved guest collaboration is normal.'
    R(67)['query']=R(67)['query'].replace('RequestMethod =~ "POST" and Path contains "/createlink"','RequestMethod =~ "POST" and IsFiles and Path contains "/createlink"')
    addwork(68,'IsFiles and RequestMethod in~ ("PATCH","PUT","DELETE") and Path matches regex @"(/items/[^/]+|/root:/.+:|/items/[^/]+:/.+:)(/content|/fields)?/?$"','Operation in~ ("FileDeleted","FileModified","FileRecycled","FileRenamed","FolderDeleted")',50,logic='Detect 50+ candidate file/item mutation requests in an hour, with optional audit. Review verb, path, actual delta and distinction from list item operations.')
    R(69)['query']=R(69)['query'].replace('dcountif(WorkSite,isnotempty(WorkSite))','dcountif(WorkSite,isnotempty(WorkSite))').replace('WorkOperations=make_set(Operation,20),','WorkOperations=make_set(Operation,20), Sites=make_set(WorkSite,50),')
    addwork(70,'RequestMethod =~ "GET" and IsTeams and Path matches regex @"/(messages|getallmessages)(/|$)"','Operation in~ ("MessageRead","MessagesListed","ChatRetrieved","MessageHostedContentRead")',50,logic='Detect 50+ Teams message reads, including channel and chat getAllMessages requests, per actor/app in an hour; attach token-related Teams audit where recorded.')
    addwork(71,'RequestMethod =~ "POST" and IsTeams and Path matches regex @"^/((me/|users/[^/]+/)?chats/[^/]+/messages|teams/[^/]+/channels/[^/]+/messages(/[^/]+/replies)?)/?$"','Operation =~ "MessageSent"',30,logic='Detect 30+ Teams message-posting Graph requests within an hour, independently of audit availability.')
    addwork(72,'IsWrite and Path matches regex @"^/((teams/[^/]+(/channels/[^/]+)?|chats/[^/]+)/(members|installedapps)|(users/[^/]+|me)/teamwork/installedapps)(/|$)"','Operation in~ ("MemberAdded","MemberRemoved","MemberRoleChanged","AppInstalled","AppUninstalled","AppUpgraded")',logic='Detect Graph Teams membership/app installation changes; attach audit evidence where available.')

    # Separate Graph successes and direct Intune evidence with actual managed device ID.
    setq(78,r'''let Intune=IntuneAuditLogs|where TimeGenerated>=ago(1d)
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
''','Match managed device GUID in Graph action path to Intune audit property GUID, within 30 minutes even across hour boundaries.','Exact GUID occurrence and time; confirm property is target device, not unrelated GUID',tune='Validate GUID role and IntuneResult. Sync/restart may be legitimate; HTTP acceptance does not establish execution.')
    R(80)['query']=R(80)['query'].replace('IsActive == true and Revoked != true and IsDeleted != true','IsActive == true and coalesce(Revoked,false)==false and coalesce(IsDeleted,false)==false').replace('| where ObservableKey has_any ("ipv4","ipv6")','| where ObservableKey in~ ("ipv4-addr:value","ipv6-addr:value")').replace('| where isnotempty(TIIP);','| extend TIKey=coalesce(tostring(parse_ipv6(TIIP)),TIIP)\n| where isnotempty(TIKey) and TIIP !contains "/";').replace('on $left.IPAddress == $right.TIIP','on $left.NormalizedIP == $right.TIKey')
    setq(81,r'''let Failures=Recent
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
''','For each successful request, find at least ten distinct earlier 401/403 requests from the same actor/app/IP/resource family inside the previous 30 minutes, including adjacent time buckets.','Entity/IP/resource-time sequence; no token theft assertion')
    R(82)['query']=R(82)['query'].replace('Subrequests=dcount(RequestId),arg_max','Subrequests=dcount(RequestId),BatchMarker=countif(Path=="/$batch"),arg_max').replace('Subrequests>1 or Path contains "/$batch"','Subrequests>1 or BatchMarker>0')
    # Claim roles parsed via explicit regex and canonical endpoint classes in MG84.
    R(84)['query']=R(84)['query'].replace('Path contains "/drive"','IsFiles')
    R(64)["title"]="High file API response volume"
    # Align history to complete buckets for volume comparison.
    for n in (23,83):
        r=R(n);r['query']=r['query'].replace('TimeGenerated < ago(3h)','TimeGenerated < bin(ago(3h),3h) and TimeGenerated >= bin(ago(14d),3h)+3h',1)
    # Keep a full day of antecedents even for the oldest request in G(3h).
    for n in (11,13,14,15,16,17,18,44,48,58):
        r=R(n)
        r['query']=r['query'].replace('ago(1d)','ago(27h)')
        r['period']='P2D'
    # Normalize audit-actor keys and false empty equality in all joins. Baseline
    # tests keep exact token case, and watchlist sample key never produces an alert.
    for r in rules:
        q=r['query']
        q=q.replace('where isnotempty(WatchKey) | distinct WatchKey','where isnotempty(WatchKey) and WatchKey!="00000000-0000-0000-0000-000000000000" | distinct WatchKey')
        q=q.replace('GraphActor == AuditActor and','isnotempty(GraphActor) and GraphActor == AuditActor and')
        q=q.replace('AuditTarget ==','AuditTarget ==')
        # Avoid counting blank operation IDs etc; raw Graph evidence remains.
        r['query']=q
    return rules
