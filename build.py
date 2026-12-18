from pathlib import Path
import json, uuid, re
P=Path(__file__).resolve().parent
ROOT=P.parent
RULES=[]
BASE=r'''// Microsoft Graph activity logs; single Entra tenant per workspace is assumed.
// TimeGenerated is event time; retain overlap for source delivery latency.
let G = (window:timespan) {
    MicrosoftGraphActivityLogs
    | where TimeGenerated >= ago(window)
    | extend Path = tolower(strcat("/",trim_start(@"/+",replace_regex(tostring(split(tostring(split(RequestUri,"?")[0]),"#")[0]),@"(?i)^https?://[^/]+",""))))
    | extend Path = replace_regex(Path, @"^/(v1\.0|beta)(/|$)", "/")
    | extend ActorKey = coalesce(UserId, ServicePrincipalId, AppId),
             Ok = ResponseStatusCode between (200 .. 299),
             IsWrite = RequestMethod in~ ("POST", "PATCH", "PUT", "DELETE"),
             TargetUser = extract(@"^/users/([^/]+)", 1, Path),
             Family = extract(@"^/([^/]+)", 1, Path)
    | where isnotempty(ActorKey)
};
let Recent = G(3h);
let Success = Recent | where Ok;
'''
# Use exact token joins; keep raw Graph identifiers for entity mapping and investigation.
SIGNINS=r'''let Auth = union isfuzzy=true
    SigninLogs, AADNonInteractiveUserSignInLogs,
    AADServicePrincipalSignInLogs, AADManagedIdentitySignInLogs, ADFSSignInLogs
    | where TimeGenerated >= ago(7d)
    | extend TokenKey = tostring(column_ifexists("UniqueTokenIdentifier", ""))
    | where isnotempty(TokenKey)
    | project TokenKey, AuthTime=TimeGenerated,
              AuthIP=tostring(column_ifexists("IPAddress", "")),
              AuthApp=tostring(column_ifexists("AppId", "")),
              AuthUA=tostring(column_ifexists("UserAgent", "")),
              AuthType=tostring(column_ifexists("Type", "")),
              AuthCountry=tostring(column_ifexists("Location", ""))
    | summarize arg_max(AuthTime, *) by TokenKey;
'''
JOIN_AUTH='''| where isnotempty(SignInActivityId)
| join kind=inner Auth on $left.SignInActivityId == $right.TokenKey
| where TimeGenerated >= AuthTime - 5m'''
AUDIT=r'''let Changes = AuditLogs
| where TimeGenerated >= ago(1d)
| where Result =~ "success" or ResultType =~ "Success"
| mv-expand Target = TargetResources
| extend AuditUser=tostring(InitiatedBy.user.id),
         AuditSP=tostring(InitiatedBy.app.servicePrincipalId),
         AuditApp=tostring(InitiatedBy.app.appId),
         TargetId=tolower(tostring(Target.id)),
         TargetType=tostring(Target.type),
         TargetName=tostring(Target.displayName), TargetUPN=tolower(tostring(Target.userPrincipalName)),
         Modified=tostring(Target.modifiedProperties), ChangedProperties=Target.modifiedProperties
| extend AuditActor=coalesce(AuditUser,AuditSP,AuditApp)
| project AuditTime=TimeGenerated, AuditId=Id, AuditActor,
          AuditUser, AuditSP, AuditApp, TargetId, TargetType,
          TargetName, TargetUPN, Modified, ChangedProperties, Action=OperationName;
'''
OFFICE=r'''let WorkloadAudit = OfficeActivity
| where TimeGenerated >= ago(1d)
| where isempty(ResultStatus) or ResultStatus in~ ("Succeeded","Success","True","PartiallySucceeded")
| extend WorkToken=tostring(AppAccessContext.UniqueTokenId),
         WorkSession=tostring(AppAccessContext.AADSessionId)
| where isnotempty(WorkToken)
| project WorkToken, WorkSession, WorkTime=TimeGenerated, Operation,
          Workload=OfficeWorkload, WorkUser=UserId, WorkObject=OfficeObjectId,
          WorkDetails=strcat(tostring(Parameters), " ", tostring(OperationProperties)),
          MailboxOwner=MailboxOwnerUPN, WorkResult=ResultStatus;
'''
# The actual source column is OfficeWorkload, not Workload.
IDENTITY=r'''let Identities = IdentityInfo
| where TimeGenerated >= ago(14d)
| where isnotempty(AccountObjectId)
| summarize arg_max(TimeGenerated, *) by AccountObjectId
| project IdentityId=tolower(AccountObjectId), UPN=tolower(AccountUPN),
          RolesAssigned=tostring(AssignedRoles), BlastRadius;
'''
NEW_PAIR=lambda key, expr, cond='Ok': f'''let History = G(14d)
| where TimeGenerated < ago(3h) and {cond}
| extend Feature = {expr}
| where isnotempty(Feature)
| distinct AadTenantId, ActorKey, AppId, Feature;
Success
| extend Feature = {expr}
| where isnotempty(Feature)
| join kind=leftanti History on AadTenantId, ActorKey, AppId, Feature'''
def add(n,title,category,severity,logic,query,sources='',tune='',triage='',confidence='Behavioral / heuristic',period='PT3H',freq='PT30M',tactics=None,tech=None,extra='',watch=''):
    assert n==len(RULES)+1,(n,len(RULES))
    base=BASE+extra
    query=base+query.strip()+'\n'
    RULES.append(dict(id=f'MG{n:02}',title=title,category=category,severity=severity,logic=logic,query=query,sources=sources.split(';') if sources else [],tune=tune,triage=triage,confidence=confidence,period=period,freq=freq,tactics=tactics or [],techniques=tech or [],watchlist=watch))
def countq(filt,threshold,window='30m',group='AadTenantId, ActorKey, AppId',measure='dcount(RequestId)',name='Requests'):
    return f'''Success
| where {filt}
| summarize {name}={measure}, arg_max(TimeGenerated, *) by {group}, Bucket=bin(TimeGenerated, {window})
| where {name} >= {threshold}'''
def audit_actor(filt,act,more='',window='30m',target=''):
    return f'''let Relevant = Changes | where {act} {more};
Success
| where {filt}
| extend GraphActor=coalesce(UserId,ServicePrincipalId,AppId)
| join kind=inner Relevant on $left.GraphActor == $right.AuditActor
| where abs(datetime_diff("minute", TimeGenerated, AuditTime)) <= {int(window[:-1])}{target}
| extend AuditDistance=abs(datetime_diff("second",TimeGenerated,AuditTime))
| summarize arg_min(AuditDistance, *) by AadTenantId,RequestId'''
def audit_target(filt,act,more='',minutes=1440):
    return f'''let Relevant = Changes | where {act} {more} | where isnotempty(TargetId);
Success
| where {filt}
| extend GraphTarget=tolower(coalesce(ServicePrincipalId,UserId))
| join kind=inner Relevant on $left.GraphTarget == $right.TargetId
| where TimeGenerated between (AuditTime .. (AuditTime + {minutes}m))
| summarize arg_max(AuditTime, *) by RequestId'''
def office(filt,ops,more='',threshold=None,measure='dcount(RequestId)',cnt='Requests'):
    q=f'''let Relevant = WorkloadAudit | where {ops} {more};
Success
| where {filt}
| where isnotempty(SignInActivityId)
| join kind=inner Relevant on $left.SignInActivityId == $right.WorkToken
| where abs(datetime_diff("minute", TimeGenerated, WorkTime)) <= 60'''
    if threshold:
        q+=f'\n| summarize {cnt}={measure}, WorkOperations=make_set(Operation,20), arg_max(TimeGenerated, *) by AadTenantId, ActorKey, AppId, Bucket=bin(TimeGenerated, 1h)\n| where {cnt} >= {threshold}'
    else: q+='\n| summarize arg_max(WorkTime, *) by RequestId'
    return q
SENS='(Path contains "/messages" or Path contains "/mailfolders" or Path contains "/drive" or Path contains "/sites" or Path contains "/chats" or Path contains "/channels")'
MAIL='(Path contains "/messages" or Path contains "/mailfolders")'
FILES='(Path contains "/drive" or Path contains "/sites")'
TEAMS='(Path contains "/chats" or Path contains "/channels")'
MAILREAD=f'RequestMethod =~ "GET" and {MAIL}'
FILEREAD=f'RequestMethod =~ "GET" and {FILES}'
WRITE='IsWrite'
PRIV='(Roles has_any ("RoleManagement.ReadWrite.Directory","Directory.ReadWrite.All","AppRoleAssignment.ReadWrite.All","Application.ReadWrite.All","Policy.ReadWrite.ConditionalAccess","Mail.ReadWrite","Files.ReadWrite.All","UserAuthenticationMethod.ReadWrite.All") or Scopes has_any ("RoleManagement.ReadWrite.Directory","Directory.ReadWrite.All","Application.ReadWrite.All","Policy.ReadWrite.ConditionalAccess","UserAuthenticationMethod.ReadWrite.All"))'
CATS=['Identity and token abuse','OAuth and workload identities','Reconnaissance','Privilege escalation and persistence','Exchange Online','SharePoint, OneDrive and Teams','Defense evasion and anomalies']
def cat(n):return CATS[0 if n<=12 else 1 if n<=26 else 2 if n<=38 else 3 if n<=50 else 4 if n<=62 else 5 if n<=72 else 6]
def R(n,title,sev,logic,q,src='',tune='',triage='',confidence='Behavioral / heuristic',period='PT3H',freq='PT30M',tactics=None,tech=None,extra='',watch=''):
    return add(n,title,cat(n),sev,logic,q,src,tune,triage,confidence,period,freq,tactics,tech,extra,watch)

R(1,'Same access token used from multiple IPs','High','Find a token that made successful calls from at least two distinct IPs within 30 minutes; the representative request is the latest one.',
'''Success
| where isnotempty(SignInActivityId) and isnotempty(IPAddress)
| summarize IPCount=dcount(IPAddress), IPs=make_set(IPAddress,50),
    arg_max(TimeGenerated, *) by AadTenantId, SignInActivityId, Bucket=bin(TimeGenerated,30m)
| where IPCount >= 2''',
tune='Exclude known proxy egress pools and distributed service infrastructure; consider ASN and network type before escalating.',triage='Compare token issuance IP, client, device, and user agent; verify whether both IPs are expected.',confidence='Exact same token; abuse inference heuristic',tactics=['CredentialAccess'],tech=['T1528','T1550'])
R(2,'Graph IP differs from token issuance IP','Medium','Compare successful API caller IP with the authentication IP for exactly the same token.',
f'''Success
{JOIN_AUTH}
| where isnotempty(IPAddress) and isnotempty(AuthIP) and IPAddress != AuthIP''',
'SigninLogs;AADNonInteractiveUserSignInLogs;AADServicePrincipalSignInLogs;AADManagedIdentitySignInLogs;ADFSSignInLogs','Tune for trusted egress, proxy/NAT, on-behalf-of flows and mobile network changes.','Inspect authentication and Graph IP reputation, token claims, and device context.','Exact token; IP mismatch heuristic','P7D',extra=SIGNINS,tactics=['CredentialAccess'],tech=['T1550'])
R(3,'Same token observed in multiple countries','High','IP-geolocate successful API calls and find distinct countries associated with one token; do not use the Graph serving-region field.',
'''Success
| where isnotempty(SignInActivityId) and isnotempty(IPAddress)
| extend Country=tostring(geo_info_from_ip_address(IPAddress).country)
| where isnotempty(Country)
| summarize Countries=make_set(Country,20), CountryCount=dcount(Country),
    IPs=make_set(IPAddress,50), arg_max(TimeGenerated, *) by AadTenantId, SignInActivityId, Bucket=bin(TimeGenerated,30m)
| where CountryCount >= 2''',
tune='Validate geo-IP accuracy, corporate VPNs and regional proxies. Country mismatch is not physical impossible-travel proof.',triage='Compare issuance IP and countries, confirm whether VPN or travel explains the requests.',confidence='Exact token; geolocation heuristic',tactics=['CredentialAccess'],tech=['T1550'])
R(4,'Same session exhibits unusual client characteristics','High','Look for multiple nonempty user agents and IPs observed for one session inside a 30-minute bucket.',
'''Success
| where isnotempty(SessionId) and isnotempty(IPAddress) and isnotempty(UserAgent)
| summarize IPs=make_set(IPAddress,50), Agents=make_set(UserAgent,30),
    IPCount=dcount(IPAddress), AgentCount=dcount(UserAgent), arg_max(TimeGenerated, *)
    by AadTenantId, SessionId, ActorKey, AppId, Bucket=bin(TimeGenerated,30m)
| where IPCount >= 2 and AgentCount >= 2''',
tune='Known browser updates, mobile networks, Microsoft middle-tier services and application clients can generate legitimate changes.',triage='Pivot to noninteractive sign-ins by SessionId and compare device and authentication context.',confidence='Exact session; behavior heuristic',tactics=['CredentialAccess'],tech=['T1550'])
R(5,'Risky sign-in followed by Graph access','High','Join medium/high-risk successful sign-ins to successful API access using exact token identifier.',
'''let RiskAuth = union isfuzzy=true SigninLogs, AADNonInteractiveUserSignInLogs
| where TimeGenerated >= ago(7d) and ResultType == "0"
| where RiskLevelDuringSignIn in~ ("medium","high") and isnotempty(UniqueTokenIdentifier)
| project RiskToken=UniqueTokenIdentifier, RiskTime=TimeGenerated, RiskLevelDuringSignIn, UserPrincipalName
| summarize arg_max(RiskTime,*) by RiskToken;
Success
| where isnotempty(SignInActivityId)
| join kind=inner RiskAuth on $left.SignInActivityId == $right.RiskToken
| where TimeGenerated >= RiskTime - 5m''','SigninLogs;AADNonInteractiveUserSignInLogs','Filter to high-impact paths or high risk for lower volume.','Review risk event type, sign-in details and downstream workload reads.','Exact token; risk-labelled authentication','P7D',tactics=['InitialAccess'],tech=['T1078'])
R(6,'Risky user accessing sensitive resources','High','Use the latest identity protection snapshot and match active risk by Entra user object ID.',
f'''let Risk = AADRiskyUsers
| where TimeGenerated >= ago(14d)
| summarize arg_max(TimeGenerated,*) by Id
| where RiskState in~ ("atRisk","confirmedCompromised")
| project RiskUser=Id, RiskState, RiskLevel;
Success
| where {SENS} and isnotempty(UserId)
| join kind=inner Risk on $left.UserId == $right.RiskUser''','AADRiskyUsers','Ensure snapshots cover tenant users; prioritize high risk and sensitive workloads.','Confirm risk remediation state and examine token/workload evidence.','Identity match, not same transaction','P14D',tactics=['Collection'],tech=['T1114','T1213'])
R(7,'New IP address for established actor and app','Medium','Compare successful IP addresses with a 14-day history excluding the current three-hour window; require a prior established actor/app.',
'''let History = G(14d) | where Ok and TimeGenerated < ago(3h);
let Established = History | summarize ActiveDays=dcount(startofday(TimeGenerated)) by AadTenantId,ActorKey,AppId | where ActiveDays >= 3;
let Known = History | where isnotempty(IPAddress) | distinct AadTenantId,ActorKey,AppId,IPAddress;
Success
| where isnotempty(IPAddress)
| join kind=inner Established on AadTenantId,ActorKey,AppId
| join kind=leftanti Known on AadTenantId,ActorKey,AppId,IPAddress
| summarize arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId,IPAddress''',
tune='Use trusted network/ASN history and extend baselines where possible.',triage='Compare sign-in IP and device; inspect actor/app business purpose.',period='P14D',tactics=['InitialAccess'],tech=['T1078'])
R(8,'Unfamiliar device accessing sensitive resources','Medium','Require a new Entra device for a previously seen actor/app and enrich using latest Defender device inventory.',
f'''let Known = G(14d) | where TimeGenerated < ago(3h) and Ok and isnotempty(DeviceId)
| distinct AadTenantId, ActorKey, AppId, DeviceId;
let Existing = Known | distinct AadTenantId, ActorKey, AppId;
let Devices = DeviceInfo | where TimeGenerated >= ago(14d) and isnotempty(AadDeviceId)
| summarize arg_max(TimeGenerated,*) by AadDeviceId
| project EntraDevice=AadDeviceId, EndpointId=DeviceId, DeviceName, OnboardingStatus;
Success
| where {SENS} and isnotempty(DeviceId)
| join kind=inner Existing on AadTenantId,ActorKey,AppId
| join kind=leftanti Known on AadTenantId,ActorKey,AppId,DeviceId
| join kind=leftouter Devices on $left.DeviceId == $right.EntraDevice''','DeviceInfo','New corporate devices and re-enrollment are expected; inventory lag can leave enrichment empty.','Check ownership, management state and authentication context.','Device ID match; novelty heuristic','P14D',tactics=['InitialAccess'],tech=['T1078'])
R(9,'Phishing click followed by Graph access','High','A user with a permitted phishing/malicious URL click performs sensitive Graph access within six hours; map UPN to object ID via IdentityInfo.',
f'''let Clicks = UrlClickEvents
| where TimeGenerated >= ago(1d)
| where ThreatTypes has_any ("Phish","Malware") and (ActionType =~ "ClickAllowed" or IsClickedThrough == true)
| project ClickTime=TimeGenerated, ClickUPN=tolower(AccountUpn), Url, NetworkMessageId
| where isnotempty(ClickUPN);
let UserClicks = Identities | join kind=inner Clicks on $left.UPN == $right.ClickUPN;
Success
| where {SENS} and isnotempty(UserId)
| join kind=inner UserClicks on $left.UserId == $right.IdentityId
| where TimeGenerated between (ClickTime .. ClickTime + 6h)
| summarize arg_max(ClickTime,*) by RequestId''','IdentityInfo;UrlClickEvents','Exclude sanctioned simulations; consider precise click and sign-in risk.','Inspect message, click verdict and token correlation; identify accessed workload.','User-object/time correlation','P14D',extra=IDENTITY,tactics=['InitialAccess'],tech=['T1566'])
R(10,'Token theft alert followed by Graph access','High','Match impacted user in Defender token/session theft alerts to successful Graph calls within six hours of alert evidence time.',
'''let TokenAlerts = AlertInfo
| where TimeGenerated >= ago(1d)
| where Title has_any ("token","cookie","session") and (Title has_any ("theft","stolen","replay","hijack") or Title contains "adversary-in-the-middle")
| project AlertId, AlertTitle=Title, AlertTime=TimeGenerated;
let Impacted = AlertEvidence | where TimeGenerated >= ago(1d) and isnotempty(AccountObjectId)
| project AlertId, AlertUser=AccountObjectId
| join kind=inner TokenAlerts on AlertId;
Success
| where isnotempty(UserId)
| join kind=inner Impacted on $left.UserId == $right.AlertUser
| where TimeGenerated between (AlertTime - 1h .. AlertTime + 6h)
| summarize arg_max(AlertTime,*) by RequestId''','AlertInfo;AlertEvidence','Alert title vocabulary varies; review tenant alert titles and evidence roles.','Open original Defender alert and compare exact session/token where available.','Entity and time correlation; not proof of same token','P1D',tactics=['CredentialAccess'],tech=['T1528'])
R(11,'Graph access after revocation or disablement','High','Match the target of a successful revoke/disable audit record to Graph activity more than one hour later. This is a grace-period heuristic.',
audit_target('isnotempty(UserId)','Action has "Revoke" or Action contains "Disable account" or (Action =~ "Update user" and Modified contains "AccountEnabled" and Modified contains "false")','| where TargetType =~ "User"').replace('tolower(coalesce(ServicePrincipalId,UserId))','tolower(UserId)').replace('AuditTime ..','AuditTime + 60m ..'),
'AuditLogs','Adjust grace to token lifetime, CAE support and policy; inspect later re-enablement and issuance time.','Validate target account, revocation scope, Graph TokenIssuedAt, and legitimate policy changes.','Target identity/time inference','P1D',extra=AUDIT,tactics=['Persistence'],tech=['T1078'])
R(12,'New user-agent for established app','Medium','Find successful user-agent values not observed for the same actor/app in the prior 14 days; require three historical active days.',
'''let History=G(14d)|where Ok and TimeGenerated < ago(3h) and isnotempty(UserAgent);
let Established=History|summarize Days=dcount(startofday(TimeGenerated)) by AadTenantId,ActorKey,AppId|where Days>=3;
let Known=History|distinct AadTenantId,ActorKey,AppId,UserAgent;
Success
| where isnotempty(UserAgent)
| join kind=inner Established on AadTenantId,ActorKey,AppId
| join kind=leftanti Known on AadTenantId,ActorKey,AppId,UserAgent
| summarize arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId,UserAgent''',tune='Normalize browser version drift or compare product families; maintenance updates are common.',triage='Compare application version, device, authentication and workload access.',period='P14D',tactics=['InitialAccess'],tech=['T1078'])
# OAuth identity changes: target service principal GUID is different from application/client ID.
CONSENT='Action in~ ("Consent to application","Add delegated permission grant","Add app role assignment to service principal","Add app role assignment to the service principal")'
APPCHANGE='Action has_any ("credential","credentials","secrets","certificate","certificates") or Action in~ ("Update application","Update service principal","Add service principal credentials")'
def sp_target(filt,act,more=''):
    return audit_target(f'({filt}) and isnotempty(ServicePrincipalId)',act,more).replace('tolower(coalesce(ServicePrincipalId,UserId))','tolower(ServicePrincipalId)')
def wl(alias,field='SearchKey'):
    return f'_GetWatchlist("{alias}") | project WatchKey=tolower(tostring({field})) | where isnotempty(WatchKey) | distinct WatchKey'
R(13,'New OAuth consent followed by sensitive Graph access','High','Look for a consent/grant record whose target GUID matches the Graph calling service principal, followed by successful sensitive access within 24 hours.',
sp_target(SENS,CONSENT),'AuditLogs','Consent records may target resource SP or omit client SP; restrict to confirmed client targets and account for approved onboarding.','Review target SP, initiating user, granted permissions and workload audit.', 'Service principal identity/time; validate target role','P1D',extra=AUDIT,tactics=['Persistence'],tech=['T1098'])
R(14,'New service principal accesses data','High','Associate a successful service principal creation with later data requests by the same tenant-local object ID.',
sp_target(SENS,'Action =~ "Add service principal"'),'AuditLogs','Exempt approved onboarding based on change ticket, not global app name.','Inspect publisher/owner, consent and target data scopes.','Service principal identity/time','P1D',extra=AUDIT,tactics=['Persistence'],tech=['T1136'])
R(15,'Admin consent followed by high-volume data access','High','Find consent/grant records with tenant-wide/admin hints, then count distinct successful sensitive requests by target service principal.',
sp_target(SENS,CONSENT,'| where Modified contains "AllPrincipals" or Modified matches regex @"(?i)isadminconsent.{0,80}true" or Action has "role assignment"')+'''
| summarize Requests=dcount(RequestId), Bytes=sum(ResponseSizeBytes), arg_max(TimeGenerated,*) by AadTenantId,ServicePrincipalId,AppId,AuditId
| where Requests >= 100''','AuditLogs','Inspect modifiedProperties for actual admin consent (boolean true, not just field presence); require expected client SP mapping. Tune 100 requests.','Verify grant scope and onboarding purpose; inspect file/mail audit.','Target identity/time heuristic; admin consent needs confirmation','P1D',extra=AUDIT,tactics=['Persistence','Collection'],tech=['T1098','T1213'])
def cred(kind):
    match = ('EntryText contains "Password" or PropertyName =~ "PasswordCredentials"' if kind=='Password'
             else 'EntryText contains "AsymmetricX509Cert" or EntryText contains "X509Certificate"')
    return f'''let CredentialChanges = AuditLogs
| where TimeGenerated >= ago(1d) and (Result =~ "success" or ResultType =~ "Success")
| where OperationName has_any ("credential","credentials","secrets","certificate","certificates") or OperationName in~ ("Update application","Update service principal")
| mv-expand T=TargetResources
| mv-expand M=T.modifiedProperties
| extend NewValue=tostring(M.newValue), OldValue=tostring(M.oldValue)
| extend Entries=parse_json(NewValue)
| mv-expand Entry=iff(isnotnull(array_length(Entries)),Entries,pack_array(Entries))
| extend EntryText=tostring(Entry)
| where {match}
| extend CredKey=tolower(coalesce(tostring(Entry.keyId),tostring(Entry.KeyId),extract(@"(?i)KeyIdentifier *= *([0-9a-f-]{{36}})",1,EntryText)))
| where isnotnull(toguid(CredKey)) and OldValue !contains CredKey
| project ChangeTime=coalesce(ActivityDateTime,TimeGenerated), ChangeId=Id, CredentialType="{kind}", CredKey;
let TokenCreds = AADServicePrincipalSignInLogs
| where TimeGenerated >= ago(1d) and isnotempty(UniqueTokenIdentifier) and isnotempty(ServicePrincipalCredentialKeyId)
| project AuthToken=UniqueTokenIdentifier, CredKey=tolower(ServicePrincipalCredentialKeyId), AuthTime=coalesce(CreatedDateTime,TimeGenerated), AuthSP=ServicePrincipalId, AuthApp=AppId, ServicePrincipalName
| join kind=inner CredentialChanges on CredKey
| where AuthTime between (ChangeTime .. ChangeTime + 1d);
Success
| where isnotempty(SignInActivityId)
| join kind=inner TokenCreds on $left.SignInActivityId == $right.AuthToken
| where TimeGenerated between (AuthTime - 5m .. ChangeTime + 1d)
| where (isempty(AuthSP) or isempty(ServicePrincipalId) or AuthSP =~ ServicePrincipalId) and (isempty(AuthApp) or isempty(AppId) or AuthApp =~ AppId)
| summarize arg_max(ChangeTime,*) by RequestId'''
R(16,'New application secret used for Graph access','High','Extract new credential key GUIDs from successful Entra audit changes with password/secret markers; match the sign-in credential key, then exact Graph token.',cred('Password'),'AuditLogs;AADServicePrincipalSignInLogs','Check actual modifiedProperties format; password rotations are expected. Marker is tenant-schema dependent.','Compare key ID with change ticket, token, and workload operations.','Exact key and token where populated','P1D',extra='',tactics=['Persistence'],tech=['T1098'])
R(17,'New application certificate used for Graph access','High','Match newly added certificate key GUIDs in Entra audit changes to workload sign-in key ID and Graph token.',cred('AsymmetricX509Cert'),'AuditLogs;AADServicePrincipalSignInLogs','Some audit records use Certificate or X509Certificate markers; inspect sample logs and adapt; exclude approved rotations.','Validate certificate thumbprint, key ID, owner and token activity.','Exact key and token where populated','P1D',tactics=['Persistence'],tech=['T1098'])
R(18,'Service principal owner change followed by data access','High','Look for owner changes on a calling service principal followed by successful sensitive Graph operations.',
sp_target(SENS,'Action has "owner" and Action has_any ("Add","Update","Remove")'),'AuditLogs','This matches SP object IDs only; owner changes targeting application object GUID require an app-object-to-SP inventory mapping.','Verify actor, added owner and changes in app behavior.','Target identity/time','P1D',extra=AUDIT,tactics=['Persistence'],tech=['T1098'])
R(19,'Dormant application resumes activity','Medium','Require app seen in days 8–14, absent in days 1–7 (excluding latest 3h), now making successful requests.',
'''let Older=G(14d)|where Ok and TimeGenerated < ago(7d)|distinct AadTenantId, AppId;
let RecentHistory=G(7d)|where Ok and TimeGenerated < ago(3h)|distinct AadTenantId,AppId;
Success
| where isnotempty(AppId)
| join kind=inner Older on AadTenantId,AppId
| join kind=leftanti RecentHistory on AadTenantId,AppId
| summarize arg_max(TimeGenerated,*) by AadTenantId,AppId''',tune='Monthly/seasonal jobs may be normal; extend retention outside scheduled rule for longer baselines.',triage='Inspect inventory and last approved use; review permissions and accessed endpoints.',period='P14D',tactics=['Persistence'],tech=['T1078'])
R(20,'New high-impact permission claims for application','High','Split token roles and scopes, compare individual high-impact claims with historical app claims, require app history.',
'''let KnownApps=G(14d)|where Ok and TimeGenerated < ago(3h)|distinct AadTenantId,AppId;
let Perms=(window:timespan){G(window)|where Ok|extend AllClaims=split(strcat(Roles," ",Scopes)," ")|mv-expand Claim=AllClaims|extend Permission=tolower(tostring(Claim))|where isnotempty(Permission)};
let Known=Perms(14d)|where TimeGenerated < ago(3h)|distinct AadTenantId,AppId,Permission;
Perms(3h)
| where Permission in ("directory.readwrite.all","approleassignment.readwrite.all","application.readwrite.all","rolemanagement.readwrite.directory","policy.readwrite.conditionalaccess","mail.readwrite","files.readwrite.all","userauthenticationmethod.readwrite.all")
| join kind=inner KnownApps on AadTenantId,AppId
| join kind=leftanti Known on AadTenantId,AppId,Permission
| summarize arg_max(TimeGenerated,*) by AadTenantId,AppId,Permission''',tune='Check role/scope serialization in your tenant; grant visibility may differ from token claims.',triage='Compare permission grant audits and confirm actual permission use; claim presence alone does not prove endpoint required it.',period='P14D',tactics=['PrivilegeEscalation'],tech=['T1098'])
R(21,'Risky service principal accessing protected data','High','Match latest Entra workload risk state by service principal object ID and successful sensitive API access.',
f'''let RiskSP=AADRiskyServicePrincipals|where TimeGenerated >= ago(14d)
| summarize arg_max(TimeGenerated,*) by Id
| where RiskState in~ ("atRisk","confirmedCompromised")
| project RiskId=Id, RiskState,RiskLevel,DisplayName;
Success
| where {SENS} and isnotempty(ServicePrincipalId)
| join kind=inner RiskSP on $left.ServicePrincipalId == $right.RiskId''','AADRiskyServicePrincipals','Risk snapshots and licensing must be available; prioritize confirmed compromise.', 'Review workload risk detection, credentials, owners and access scope.','SP identity match','P14D',tactics=['Collection'],tech=['T1078'])
R(22,'Unfamiliar app accesses priority mailbox','High','Match target mailbox GUID/UPN to the priority identity watchlist; detect app that had not accessed that target in prior 14 days.',
f'''let Priority={wl("MGPriorityIdentities")};
let Known=G(14d)|where Ok and TimeGenerated < ago(3h) and {MAILREAD}
| extend MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
| distinct AadTenantId,AppId,MailboxKey;
Success
| where {MAILREAD}
| extend MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
| join kind=inner Priority on $left.MailboxKey == $right.WatchKey
| join kind=leftanti Known on AadTenantId,AppId,MailboxKey
| summarize arg_max(TimeGenerated,*) by AadTenantId,AppId,MailboxKey''','Watchlist:MGPriorityIdentities','Seed both object ID and normalized UPN aliases for each mailbox; this misses aliases and opaque targets. Exempt approved new integrations.','Verify target identity, app consent and MailItemsAccessed records.','Watchlist identity/novelty heuristic','P14D',watch='MGPriorityIdentities',tactics=['Collection'],tech=['T1114'])
R(23,'Application-only API call volume spike','Medium','Compare current three-hour appetite of app-context requests against prior active three-hour buckets; exclude delegated context.',
'''let History=G(14d)|where Ok and isempty(UserId) and isnotempty(ServicePrincipalId) and TimeGenerated < ago(3h)
| summarize N=dcount(RequestId) by AadTenantId,ServicePrincipalId,AppId,Bucket=bin(TimeGenerated,3h)
| summarize Avg=avg(N),Buckets=count() by AadTenantId,ServicePrincipalId,AppId|where Buckets>=5;
Success
| where isempty(UserId) and isnotempty(ServicePrincipalId)
| summarize Requests=dcount(RequestId), arg_max(TimeGenerated,*) by AadTenantId,ServicePrincipalId,AppId
| join kind=inner History on AadTenantId,ServicePrincipalId,AppId
| where Requests >= 100 and Requests >= 5*Avg''',tune='Compare same business hours, workload and scheduled jobs; absence of UserId is a context heuristic.',triage='Use service principal sign-in logs and roles to validate identity type, then inspect endpoints.',period='P14D',tactics=['Collection'],tech=['T1213'])
R(24,'Managed identity accesses a new Graph resource family','High','Match managed identity token issuance, then detect new API root family compared with prior history for the same service principal.',
'''let MI=AADManagedIdentitySignInLogs|where TimeGenerated >= ago(7d)
| where isnotempty(UniqueTokenIdentifier)
| project MIKey=UniqueTokenIdentifier, MITime=TimeGenerated
| summarize arg_max(MITime,*) by MIKey;
let Seen=G(14d)|where Ok and TimeGenerated < ago(3h) and isnotempty(ServicePrincipalId)
| distinct AadTenantId,ServicePrincipalId,Family;
let Known=Seen|distinct AadTenantId,ServicePrincipalId;
Success
| where isnotempty(SignInActivityId) and isnotempty(Family) and isnotempty(ServicePrincipalId)
| join kind=inner MI on $left.SignInActivityId == $right.MIKey
| join kind=inner Known on AadTenantId,ServicePrincipalId
| join kind=leftanti Seen on AadTenantId,ServicePrincipalId,Family
| summarize arg_max(TimeGenerated,*) by AadTenantId,ServicePrincipalId,Family''','AADManagedIdentitySignInLogs','Exclude newly approved workloads; resource family is coarse and does not distinguish subresource.', 'Inspect managed identity origin and workload assignment.','Exact token plus novelty','P14D',tactics=['Discovery'],tech=['T1078'])
R(25,'App with missing verified publisher accesses sensitive resources','High','Join latest OAuth app governance inventory by OAuth application ID; flag missing verified publisher ID (origin is carried as review context).',
f'''let Inventory=OAuthAppInfo
| extend InvTime=todatetime(column_ifexists("Timestamp",column_ifexists("TimeGenerated",datetime(null))))
| where InvTime >= ago(14d) and isnotempty(OAuthAppId)
| summarize arg_max(InvTime,*) by OAuthAppId
| extend PublisherId=tostring(VerifiedPublisher.VerifiedPublisherId)
| where isempty(PublisherId)
| project InventoryApp=OAuthAppId, InventoryName=AppName, PublisherId, AppOrigin,PrivilegeLevel;
Success
| where {SENS}
| join kind=inner Inventory on $left.AppId == $right.InventoryApp
| summarize arg_max(TimeGenerated,*) by AadTenantId,AppId,ActorKey''','OAuthAppInfo','App governance preview table may only be in Defender advanced hunting; only deploy if available in analytics context. Missing verification is not malicious; approve internal apps.', 'Verify publisher in Entra, consent and actual resource access.','App ID match; publisher risk heuristic','P14D',tactics=['Collection'],tech=['T1213'])
R(26,'Authentication method change for an established app','High','Compare current Graph ClientAuthMethod against historical observed methods for the same app/service principal; enrich investigation with exact sign-in token.',
'''let Old=G(14d)|where Ok and TimeGenerated < ago(3h) and isnotempty(ServicePrincipalId)
| distinct AadTenantId,AppId,ServicePrincipalId,ClientAuthMethod;
let Known=Old|distinct AadTenantId,AppId,ServicePrincipalId;
Success
| where isnotempty(ServicePrincipalId) and isnotnull(ClientAuthMethod)
| join kind=inner Known on AadTenantId,AppId,ServicePrincipalId
| join kind=leftanti Old on AadTenantId,AppId,ServicePrincipalId,ClientAuthMethod
| summarize arg_max(TimeGenerated,*) by AadTenantId,AppId,ServicePrincipalId,ClientAuthMethod''',tune='0/public, 1/secret, 2/certificate per schema; verify nulls and sanctioned changes.',triage='Compare credential key and recent rotation events in sign-in/audit logs.',period='P14D',tactics=['CredentialAccess'],tech=['T1078'])
# Discovery: Graph path root/segments are anchored, so user IDs containing words do not trigger.
disc=[
(27,'Mass user enumeration','Family == "users" and Path !contains "/messages" and Path !contains "/drive" and Path !contains "/calendar"',80,'Users/identity inventory and sync tools may query frequently.','Review endpoint diversity, query parameters, caller permission and authentication context.','T1087'),
(28,'Mass group enumeration','Family == "groups" and Path !contains "/drive" and Path !contains "/conversations"',60,'Group provisioning and membership sync often generate this pattern.','Review group types, privileged group targets and sign-in context.','T1069'),
(29,'Directory role enumeration','Family in ("directoryroles","rolemanagement")',30,'Privileged access reviews and governance jobs may be normal.','Check role discovery by new or unexpected app; investigate subsequent privileged changes.','T1069'),
(30,'Application registration discovery','Family == "applications"',50,'Application inventory and registration review tools may be expected.','Review app ownership and whether credential or permission changes follow.','T1526'),
(31,'Service principal discovery','Family == "serviceprincipals" and Path !contains "/approleassignments" and Path !contains "/approleassignedto" and Path !contains "/oauth2permissiongrants"',50,'Inventory and Cloud Security Posture Management can be noisy.','Identify target service principals and subsequent credential changes.','T1526'),
(32,'OAuth grant enumeration','Path matches regex @"^/((users|serviceprincipals)/[^/]+/|me/)?oauth2permissiongrants(/|$)"',25,'Consent review automation may enumerate grants.','Review app identity and whether new grant operations follow.','T1526'),
(33,'Application role assignment enumeration','Path matches regex @"(^|/)approleassign(edto|ments)(/|$)"',25,'Access reviews and permission inventory jobs may legitimately enumerate role bindings.','Inspect targeted client/resource identities and actor permissions.','T1069'),
(34,'Conditional Access policy discovery','Path startswith "/identity/conditionalaccess"',20,'Security posture scanners and admins may inspect policies.','Determine whether policy reads precede changes or risky access.','T1087'),
(35,'Managed or directory device enumeration','Family in ("devices","devicemanagement")',70,'Device inventory or Intune management tools may be noisy.','Verify caller and compare managed device/device inventory.','T1018'),
(36,'Authentication method discovery across users','Path matches regex @"^/users/[^/]+/authentication(/|$)"',10,'Helpdesk and authentication method reporting may be authorized.','Review distinct target users, privileged accounts and subsequent MFA changes.','T1087'),
(37,'Security incident or alert discovery','Family == "security" and Path matches regex @"(/incidents|/alerts|/alerts_v2)(/|$)"',20,'SIEM/SOAR and security tools often read these endpoints.','Check authorized security app inventory, actor and subsequent incident updates.','T1518')]
for n,title,filt,threshold,tune,triage,tech in disc:
    metric='dcount(TargetUser)' if n==36 else 'dcount(RequestId)'
    metricname='TargetUsers' if n==36 else 'Requests'
    R(n,title,'High' if n>=36 else 'Medium',f'Count distinct {"target user identifiers" if n==36 else "request IDs"} for successful GET operations in the specified resource family within 30 minutes; threshold {threshold}.',
      countq(f'RequestMethod =~ "GET" and ({filt})',threshold,measure=metric,name=metricname),tune=tune,triage=triage,tactics=['Discovery'],tech=[tech])
R(38,'Multiple directory resource families enumerated','High','Detect five or more directory resource families read by the same app/actor in 30 minutes with at least 50 requests.',
'''Success
| where RequestMethod =~ "GET" and Family in ("users","groups","directoryroles","rolemanagement","applications","serviceprincipals","oauth2permissiongrants","devices","identity")
| summarize Families=make_set(Family,20), FamilyCount=dcount(Family), Requests=dcount(RequestId), arg_max(TimeGenerated,*)
 by AadTenantId,ActorKey,AppId,Bucket=bin(TimeGenerated,30m)
| where FamilyCount >= 5 and Requests >= 50''',tune='Authorized tenant inventory and compliance tools may touch all directory families.',triage='Inspect client, token context and whether privileged writes follow.',tactics=['Discovery'],tech=['T1087','T1069','T1526'])
# Directory writes: audit confirmation by initiating actor and short time proximity.
ROLE='(Path startswith "/directoryroles" or Path startswith "/rolemanagement/directory")'
AUTH='Path matches regex @"^/(users/[^/]+|me)/authentication(/|$)"'
ACTIONS=[
(39,'Privileged directory role assignment','High','RequestMethod =~ "POST" and Path matches regex @"^/(rolemanagement/directory/roleassignments|directoryroles/[^/]+/members/[$]ref)/?$"','Action startswith "Add member to role" or Action =~ "Add scoped member to role"','Directory role change by a Graph actor, audit action within 30 minutes.','Validate exact role ID and target principal; exclude approved PIM assignments.','Inspect target role, actor privilege, PIM request and access after assignment.','PrivilegeEscalation','T1098'),
(41,'Unexpected PIM eligibility or activation','High',f'IsWrite and {ROLE}','Action has_any ("eligible","eligibility","activation","activate","PIM") and Action has "role"','Identify PIM role request and audit eligibility or activation operation by actor.','Approved PIM workflows and emergency access are expected.','Check approval, justification, role scope and subsequent API activity.','PrivilegeEscalation','T1098'),
(42,'High-impact app permission grant','High','IsWrite and (Path contains "/approleassignments" or Path contains "/approleassignedto" or Family=="oauth2permissiongrants")',CONSENT,'Correlate Graph write to audit permission grant; flag all as candidate high-impact until permission ID is resolved.','Resolve granted app role/scope in Modified and resource inventory; allow approved integrations.','Confirm permission scope and target service principal; inspect subsequent use.','PrivilegeEscalation','T1098'),
(43,'Unexpected user account creation','High','RequestMethod =~ "POST" and Path in ("/users","/users/")','Action in~ ("Add user","Create User")','Confirm a Graph user creation request with a nearby audit event by the same actor.','Allow approved identity lifecycle/provisioning jobs (with ticket and owner).','Verify new user, source IP, license, role and sign-in history.','Persistence','T1136'),
(44,'Guest invitation followed by sensitive resource access','High',SENS,'Action has "invite" or Action has "invitation"','Correlate guest invitation target to subsequent successful sensitive access by that user in 24 hours.','Guest invitations and collaboration are expected; use guest target and resource sensitivity.','Verify inviter, external tenant, guest membership and consent.','InitialAccess','T1078'),
(45,'Unexpected user password or credential reset','High','(RequestMethod =~ "PATCH" and Path matches regex @"^/users/[^/]+/?$") or (RequestMethod =~ "POST" and Path matches regex @"^/(me|users/[^/]+)/(changepassword|authentication/(passwordmethods|methods)/[^/]+/resetpassword)/?$")','Action has "password" and Action has_any ("reset","change","update")','Detect Graph user write/reset with a nearby password audit operation by the same actor.','Self-service password reset and helpdesk activities may be routine.','Confirm target account, requestor ticket and subsequent sign-in.','Persistence','T1098'),
(46,'MFA method registration for priority identity','High',f'RequestMethod in~ ("POST","PATCH","PUT") and ({AUTH}) and Path !contains "/passwordmethods" and Path !endswith "/resetpassword"','Action has_any ("register","registered","add","added","update","updated") and (Action has_any ("authentication","method") or Action contains "security info")','Correlate authentication-method write by actor with audit target on priority identity watchlist.','Seed priority identity IDs; distinguish normal enrollment and admin-assisted registration.','Validate registered method, actor, target and approval.','Persistence','T1098'),
(47,'Authentication method removed or replaced','High',f'RequestMethod in~ ("DELETE","PATCH","PUT") and ({AUTH}) and Path !contains "/passwordmethods"','Action has_any ("delete","deleted","remove","removed","update","updated","change","changed") and (Action has_any ("authentication","method") or Action contains "security info")','Correlate Graph authentication-method changes with a nearby successful audit event by actor.','Legitimate method migrations and helpdesk interventions may be common.','Inspect old/new authentication method and confirm change was expected.','Persistence','T1556'),
(48,'Re-enabled user performs Graph access','High','isnotempty(UserId)','Action contains "Enable account" or (Action =~ "Update user" and Modified contains "AccountEnabled" and Modified contains "true")','Match re-enable audit target to succeeding Graph activity for that user.','Check modifiedProperties old/new Boolean; automated reactivations are expected.','Confirm identity lifecycle ticket, disablement reason and new authentication.','Persistence','T1098'),
(49,'Federated identity credential changed','High','IsWrite and Path contains "/federatedidentitycredentials"','Action has_any ("federated","federation","credential","credentials") or Action =~ "Update application"','Detect Graph federated credential write with adjacent directory audit actor change.','Approved workload federation onboarding, deployment and rotation may be normal.','Inspect target app, issuer/subject/audience and authorized pipeline.','Persistence','T1098'),
(50,'Application redirect or federation settings changed','High','IsWrite and (Family=="applications" or Path contains "/federationconfiguration")','Action has "application" or Action has "federation"','Graph write correlated with audit property names for redirect URIs or federation settings.','Require actual changed values; expected app registration updates may be frequent.','Inspect old/new redirect locations or federation settings and verify ownership.','Persistence','T1556')]
for n,title,sev,filt,act,logic,tune,triage,ta,te in ACTIONS:
    if n==41: # insert MG40 immediately before
        R(40,'Privileged role-assignable group membership change','High','Correlate Graph group membership writes with a successful membership audit event for a configured privileged group.',
          f'''let PriorityGroups={wl("MGPrivilegedGroups")};
let Relevant=Changes|where Action has_any ("member","membership") and Action has_any ("add","update","remove")
| join kind=inner PriorityGroups on $left.TargetId == $right.WatchKey;
Success
| where IsWrite and Path matches regex @"^/groups/[^/]+/members(/|$)"
| extend GroupId=extract(@"^/groups/([^/]+)",1,Path), GraphActor=coalesce(UserId,ServicePrincipalId,AppId)
| join kind=inner Relevant on $left.GroupId == $right.TargetId
| where GraphActor == AuditActor and abs(datetime_diff("minute",TimeGenerated,AuditTime)) <= 30
| summarize arg_max(AuditTime,*) by RequestId''','AuditLogs;Watchlist:MGPrivilegedGroups','Maintain role-assignable group object IDs; ensure audit target group is recorded.','Verify group role assignments, membership delta and change authorization.','Actor, group target and time','P1D',extra=AUDIT,watch='MGPrivilegedGroups',tactics=['PrivilegeEscalation'],tech=['T1098'])
    more=''
    watch=''
    if n==42: more='| where Modified has_any ("RoleManagement","Directory","Mail","Files","AppRoleAssignment","Policy") or Action has "role assignment"'
    if n==46:
        more=f'| join kind=inner ({wl("MGPriorityIdentities")}) on $left.TargetId == $right.WatchKey'
        watch='MGPriorityIdentities'
    if n==50: more='| where Modified has_any ("ReplyUrls","RedirectUris","Federation","IssuerUri","PassiveLogOnUri")'
    if n in (44,48):
        q=audit_target(filt,act,'| where TargetType =~ "User"').replace('tolower(coalesce(ServicePrincipalId,UserId))','tolower(UserId)')
    elif n in (45,46,47):
        target=r"""
| extend GraphUserTarget=tolower(iff(Path startswith "/me/",UserId,url_decode(TargetUser)))
| where TargetType =~ "User" and isnotempty(GraphUserTarget) and (GraphUserTarget == TargetId or GraphUserTarget == TargetUPN)"""
        q=audit_actor(filt,act,more,target=target)
        logic+=' Require the Graph target to match the audit user ID or UPN. For /me use the delegated user ID.'
        tune+=' A missing target or an unresolvable UPN prevents a match.'
    else:q=audit_actor(filt,act,more)
    R(n,title,sev,logic,q,'AuditLogs'+(';Watchlist:'+watch if watch else ''),tune,triage,'Actor or target identity/time; verify request and audit object','P1D',extra=AUDIT,watch=watch,tactics=[ta],tech=[te])

# Exchange OfficeActivity correlation. Token is reliable when present; otherwise direct
# Graph evidence is available with optional per-rule auth pivot, not a confirmed workload event.
for n,title,filt,ops,threshold,metric,mname,tune,triage in [
(51,'Mass mailbox reading',MAILREAD,'Operation in~ ("MailItemsAccessed","MessageBind","FolderBind")',100,'dcount(RequestId)','Requests','Email clients and archive integrations can create high volumes; tune by app and mailbox.','Confirm audit owner, access type, and count of distinct message items where logged.'),
(52,'One app accesses multiple mailboxes',MAILREAD,'Operation in~ ("MailItemsAccessed","MessageBind","FolderBind")',10,'dcountif(MailboxOwner,isnotempty(MailboxOwner))','MailboxCount','Backup, compliance and mail security apps legitimately access many mailboxes.','Identify all affected mailbox owners, app grant and business purpose.'),
(53,'Unusual mailbox search activity',f'{MAILREAD} and (RequestUri contains "$search" or RequestUri contains "%24search" or RequestUri contains "$filter" or RequestUri contains "%24filter")','Operation in~ ("MailItemsAccessed","MessageBind","FolderBind")',30,'dcount(RequestId)','SearchRequests','Search filters are normal; distinguish new app and sensitive target.','Inspect query metadata safely, determine owner and review search audit coverage.'),
(54,'High-volume mailbox attachment retrieval','RequestMethod =~ "GET" and Path contains "/attachments"','Operation in~ ("AttachmentAccess","MailItemsAccessed")',50,'dcount(RequestId)','AttachmentRequests','Archive, antivirus and backup workflows can retrieve many attachments.','Review mailbox and affected items; confirm data sensitivity.'),
(55,'Unexpected inbox rule creation or modification','IsWrite and Path contains "/messagerules"','Operation in~ ("New-InboxRule","Set-InboxRule","UpdateInboxRules")',None,'','', 'Rule synchronization and user mail organization are normal; check forwarding or deletion actions.','Inspect workload parameters and exact new rule actions; verify user intent.'),
(56,'Mailbox forwarding behavior','IsWrite and (Path contains "/messagerules" or Path contains "/mailboxsettings" or Path contains "/forward")','Operation in~ ("New-InboxRule","Set-InboxRule","UpdateInboxRules","Set-Mailbox","Send")',None,'','','Require forwarding-related audit properties; forwarding alone may be authorized.','Inspect recipient domain, rule/forward destination and message trace.'),
(59,'Mass message deletion or movement','(RequestMethod =~ "DELETE" and Path contains "/messages") or (RequestMethod =~ "POST" and Path contains "/move")','Operation in~ ("Move","MoveToDeletedItems","SoftDelete","HardDelete")',50,'dcount(RequestId)','Requests','Mailbox cleanup, retention and migrations may be expected.','Inspect affected items, folder destinations and legitimate retention policy.'),
(60,'Mailbox settings changed unexpectedly','IsWrite and Path contains "/mailboxsettings"','Operation in~ ("Set-Mailbox","Set-MailboxRegionalConfiguration","Set-MailboxAutoReplyConfiguration","UpdateInboxRules")',None,'','','Mailbox settings changes are not inherently suspicious; confirm actual operation and account.','Review old and new settings and change history.'),
(62,'Contact or calendar data collection','RequestMethod =~ "GET" and (Path contains "/contacts" or Path contains "/calendar" or Path contains "/events")','Operation in~ ("MailItemsAccessed","FolderBind","MessageBind","Create","Update")',100,'dcount(RequestId)','Requests','Calendar sync produces high request volumes. Audit events may not capture direct contact/calendar reads.','Verify target users, app purpose, scope and record availability.')
]:
    # Fill MG57–58 before MG59 and MG61 before MG62, preserving numbering.
    if n==59:
        R(57,'Mass email sending with outgoing email evidence','High','Find 30+ successful send/reply/forward Graph requests in one hour by a delegated user and correlate outbound mail telemetry using normalized sender address.',
          '''let Senders=Identities|where isnotempty(UPN);
let Outgoing=EmailEvents|where TimeGenerated>=ago(3h) and EmailDirection in~ ("Outbound","Intra-org")
| extend Sender=tolower(SenderFromAddress)|where isnotempty(Sender)
| summarize MailCount=dcount(NetworkMessageId) by Sender,Bucket=bin(TimeGenerated,1h);
Success
| where RequestMethod =~ "POST" and Path matches regex @"(/sendmail|/send|/reply|/replyall|/forward)(/|$)" and isnotempty(UserId)
| summarize Requests=dcount(RequestId),arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId,Bucket=bin(TimeGenerated,1h)
| where Requests>=30
| join kind=inner Senders on $left.UserId == $right.IdentityId
| join kind=inner Outgoing on $left.UPN == $right.Sender, Bucket
| where MailCount>=20''','IdentityInfo;EmailEvents','Shared mailboxes and app-only senders require target mapping; aliases, BCC and multiple recipients differ from API call counts.','Review email direction, recipients, delivery and suspicious subjects; confirm sending app.','User email and time; not per-message linkage','P14D',extra=IDENTITY,tactics=['InitialAccess'],tech=['T1566'])
        R(58,'Suspicious OAuth consent followed by sending email','High','Join successful send/reply/forward requests to recent consent targeting the calling service principal; correlate to a token-linked Exchange Send record when populated.',
          (sp_target('RequestMethod =~ "POST" and Path matches regex @"(/sendmail|/send|/reply|/replyall|/forward)(/|$)"',CONSENT)+'''
| join kind=inner (WorkloadAudit|where Operation in~ ("Send","SendAs","SendOnBehalf")) on $left.SignInActivityId == $right.WorkToken
| where abs(datetime_diff("minute", TimeGenerated, WorkTime)) <= 60
| summarize arg_max(WorkTime,*) by RequestId'''),'AuditLogs;OfficeActivity','Approved notification/send apps are expected; require confirmed client SP and Exchange token fields.','Validate consent, app publisher, mailbox sender, recipients and email trace.','SP/time plus exact workload token','P1D',extra=AUDIT+OFFICE,tactics=['Persistence','InitialAccess'],tech=['T1098','T1566'])
    if n==62:
        R(61,'Priority mailbox access with native workload evidence','High','Match a successful Graph mail read to Exchange audit using exact token; identify priority mailbox via owner UPN watchlist.',
          f'''let Priority={wl("MGPriorityIdentities")};
let Relevant=WorkloadAudit|where Operation in~ ("MailItemsAccessed","MessageBind","FolderBind") and isnotempty(MailboxOwner)
| extend MailboxKey=tolower(MailboxOwner)
| join kind=inner Priority on $left.MailboxKey == $right.WatchKey;
Success
| where {MAILREAD} and isnotempty(SignInActivityId)
| join kind=inner Relevant on $left.SignInActivityId == $right.WorkToken
| where abs(datetime_diff("minute",TimeGenerated,WorkTime)) <= 60
| summarize arg_max(WorkTime,*) by RequestId''','OfficeActivity;Watchlist:MGPriorityIdentities','Add priority mailbox UPNs, not only user GUIDs; approve necessary mail clients.','Verify mailbox owner, accessed operations, app grant and actor identity.','Exact token plus mailbox audit identity','P1D',extra=OFFICE,watch='MGPriorityIdentities',tactics=['Collection'],tech=['T1114'])
    more='| where WorkDetails has_any ("ForwardTo","ForwardAsAttachmentTo","RedirectTo","ForwardingSmtpAddress","ForwardingAddress")' if n==56 else ''
    filtq=office(filt,ops,more,threshold,metric,mname)
    R(n,title,'Medium' if n==62 else 'High',f'Correlate successful Graph API activity in the matching mailbox resource path with a relevant Exchange audit operation via shared token and a 60-minute window.'+(f' Require {threshold} distinct {mname.lower()}.' if threshold else ''),filtq,'OfficeActivity',tune,triage,'Exact token; related workload operation, not per-request proof','P1D',extra=OFFICE,tactics=['Collection' if n!=59 else 'Impact'],tech=['T1114'] if n!=59 else ['T1070'])
# SharePoint / OneDrive / Teams; file audit operations can be consolidated.
for n,title,filt,ops,threshold,metric,mname,more,tune,triage in [
(63,'Mass SharePoint or OneDrive content retrieval',FILEREAD,'Operation in~ ("FileAccessed","FileDownloaded","FileSyncDownloadedFull")',100,'dcount(RequestId)','Requests','','Sync, indexing and backup tools may be high volume.','Validate actual file access/download records, app identity and data owner.'),
(64,'Unusual file API response volume',FILEREAD,'Operation in~ ("FileAccessed","FileDownloaded","FileSyncDownloadedFull")',52428800,'sum(ResponseSizeBytes)','ResponseBytes','','API response volume is not exact downloaded content; baseline by app and workload.','Check downloaded files, distinct objects and expected business operation.'),
(65,'Access to sensitivity-labelled files',FILEREAD,'Operation in~ ("FileAccessed","FileDownloaded","FileSyncDownloadedFull")',None,'','','| where isnotempty(WorkLabel)','Any label is a broad proxy; filter to your high-sensitivity label IDs.','Validate label, file owner and app business purpose.'),
(66,'External sharing permission changes','IsWrite and (Path contains "/invite" or Path contains "/permissions")','Operation in~ ("SharingInvitationCreated","SharingSet","AddedToSecureLink","SharingInvitationAccepted")',None,'','','','External destination is not guaranteed by API path; check workload event recipient/domain.','Identify recipient, sharing type, link permissions and data sensitivity.'),
(67,'Anonymous sharing link created','RequestMethod =~ "POST" and Path contains "/createlink"','Operation =~ "AnonymousLinkCreated"',None,'','','','Organization-level link controls and approved external collaboration can explain this.','Verify link scope, item, requester and whether it was subsequently used.'),
(68,'Mass file deletion or modification','IsWrite and (Path contains "/drive" or Path contains "/sites")','Operation in~ ("FileDeleted","FileModified","FileRecycled","FileRenamed","FolderDeleted")',50,'dcount(RequestId)','Requests','','Migration and sync jobs can modify large numbers of files.','Confirm audit result, impacted site/object and restoration availability.'),
(69,'Cross-site collection',FILEREAD,'Operation in~ ("FileAccessed","FileDownloaded","FileSyncDownloadedFull")',10,'dcountif(WorkSite,isnotempty(WorkSite))','SiteCount','','DLP, search, compliance and backup integrations may span many sites.','Inspect site set, labels and app authorization; audit token is broader than one request.'),
(70,'Teams chat or channel message collection',f'RequestMethod =~ "GET" and {TEAMS} and Path contains "/messages"','Operation in~ ("MessageRead","MessagesRead","ChatRetrieved","ChannelMessageRead","MessageAccessed")',50,'dcount(RequestId)','Requests','','Teams audit operation coverage varies; verify event names in your tenant. API reads are primary evidence.','Review target chat/channel IDs and the associated Teams audit if available.'),
(71,'Mass Teams message posting',f'RequestMethod =~ "POST" and {TEAMS} and Path contains "/messages"','Operation in~ ("MessageSent","ChatMessageSent","ChannelMessageSent")',30,'dcount(RequestId)','Requests','','Approved bots and notifications may post frequently; check audit action names.','Verify posted message content in approved audit workflow and destination/chat scope.'),
(72,'Unexpected Teams membership or app installation changes','IsWrite and (Family in ("teams","chats") or Path contains "/teamwork") and (Path contains "/members" or Path contains "/installedapps")','Operation in~ ("MemberAdded","MemberRemoved","MemberRoleChanged","AppInstalled","AppUninstalled","AppUpgraded")',None,'','','','Teams provisioning may be routine. Verify supported audit operation names.','Review target team, membership/integration changes and change authorization.')
]:
    expanded=OFFICE.replace('MailboxOwner=MailboxOwnerUPN, WorkResult=ResultStatus;', 'MailboxOwner=MailboxOwnerUPN, WorkResult=ResultStatus, WorkLabel=SensitivityLabelId, WorkSite=Site_;')
    # for Teams, do not assume OfficeActivity exposes read audit events. Keep graph reads as signal;
    # link optional evidence without suppressing Graph detection.
    if n in (70,71,72):
        if n==70:
            filtq=countq(filt,50,window='1h')
        elif n==71:
            filtq=countq(filt,30,window='1h')
        else:filtq=f'Success\n| where {filt}'
        teams_join=f'''let TeamsAudit=WorkloadAudit|where Workload has "Teams" and ({ops})
| summarize RelatedTeamsOperations=make_set(Operation,30), LastTeamsAudit=max(WorkTime) by WorkToken;
'''
        filtq=filtq+'''
| join kind=leftouter TeamsAudit on $left.SignInActivityId == $right.WorkToken
| extend TeamsAuditMatched=isnotnull(LastTeamsAudit)'''
        R(n,title,'High' if n!=72 else 'Medium','Detect Graph activity on Teams paths; optional token-linked Teams audit is enrichment and not a condition for detection.',filtq,'OfficeActivity',tune,triage,'Graph behavior; exact token enrichment where available','P1D',extra=expanded+teams_join,tactics=['Collection' if n==70 else 'Persistence'],tech=['T1213'] if n==70 else ['T1098'])
    else:
        query=office(filt,ops,more,threshold,metric,mname)
        if n==64:
            # Count each request's response only once after potential many-to-many token association.
            query=f'''let Relevant=WorkloadAudit|where {ops};
Success
| where {filt} and isnotempty(SignInActivityId)
| join kind=inner Relevant on $left.SignInActivityId == $right.WorkToken
| where abs(datetime_diff("minute",TimeGenerated,WorkTime)) <= 60
| summarize arg_max(WorkTime,*) by RequestId
| summarize ResponseBytes=sum(ResponseSizeBytes), Requests=dcount(RequestId),arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId,Bucket=bin(TimeGenerated,1h)
| where ResponseBytes >= 52428800'''
        R(n,title,'High','Match the successful Graph resource request to relevant Microsoft 365 audit operations by exact token and time.'+(f' Require {threshold:,} {mname} in one hour.' if threshold else ''),query,'OfficeActivity',tune,triage,'Exact token; workload association, not exact file/transaction','P1D',extra=expanded,tactics=['Collection' if n in (63,64,65,69) else 'Impact'],tech=['T1530'] if n in (63,64,65,69) else ['T1565'])

R(73,'Conditional Access policy weakened or changed','High','Correlate Graph Conditional Access write to nearby policy update/deletion audit by actor; capture state hints for analyst review.',
audit_actor('IsWrite and Path matches regex @"^/identity/conditionalaccess/policies(/[^/]+)?/?$"', 'Action in~ ("Update Conditional Access policy","Delete Conditional Access policy","Add Conditional Access policy")',target=r"""
| extend PolicyId=extract(@"^/identity/conditionalaccess/policies/([^/]+)",1,Path)
| where (RequestMethod =~ "POST" and isempty(PolicyId) and Action startswith "Add ") or
    (isnotempty(PolicyId) and PolicyId == TargetId and ((RequestMethod =~ "DELETE" and Action startswith "Delete ") or (RequestMethod =~ "PATCH" and Action startswith "Update ")))"""),
'AuditLogs','Differentiate disable, report-only, exclusion and legitimate policy hardening. Inspect modifiedProperties; not all modifications weaken security.','Check before/after state, exclusions, requester, approval and subsequent authentication.','Actor and time; change evidence','P1D',extra=AUDIT,tactics=['DefenseEvasion'],tech=['T1562'])
R(74,'Unusual security alert or incident status modification','High','Identify successful Graph PATCH of incident/alert resources by an app not previously seen updating security objects; correlate alert context by alert ID or actor/time where applicable.',
'''let Known=G(14d)|where Ok and TimeGenerated < ago(3h) and RequestMethod =~ "PATCH" and Family=="security"
| distinct AadTenantId,ActorKey,AppId;
let Alerts=AlertInfo|where TimeGenerated>=ago(1d)|project DefAlertId=AlertId,DefTitle=Title,DefSeverity=Severity,DefAlertTime=TimeGenerated;
Success
| where RequestMethod =~ "PATCH" and Family=="security" and Path matches regex @"^/security/(incidents|alerts|alerts_v2)/[^/]+"
| join kind=leftanti Known on AadTenantId,ActorKey,AppId
| extend SecurityObject=extract(@"(?i)/security/(?:incidents|alerts|alerts_v2)/([^/?]+)",1,RequestUri)
| join kind=leftouter Alerts on $left.SecurityObject == $right.DefAlertId''','AlertInfo','Approved SOAR and new security tooling are expected. API alert IDs need not equal Defender AlertId; missing match is not proof.','Inspect alert/incident audit history and status, classification or assignment change.','Novel API actor; optional object match','P14D',tactics=['DefenseEvasion'],tech=['T1562'])
R(75,'Authentication policy weakened or modified','High','Detect Graph write to authentication/security-defaults policy resources plus matching successful directory policy audit by actor.',
audit_actor('IsWrite and (Path startswith "/policies/authenticationmethodspolicy" or Path startswith "/policies/identitysecuritydefaultsenforcementpolicy" or Path startswith "/policies/authorizationpolicy")','(Action has_any ("authentication","authorization") or Action contains "security defaults") and Action has_any ("update","delete","set","reset")'),
'AuditLogs','Validate the changed properties and whether security was actually weakened; approved policy rollout can trigger.','Compare old/new policy and scope; inspect follow-on sign-in risks.','Actor/time and mutation evidence','P1D',extra=AUDIT,tactics=['DefenseEvasion'],tech=['T1562'])
R(76,'Mass directory object deletion','High','Detect 10+ successful DELETE requests against distinct user/group/application/service principal paths within 30 minutes, with nearby successful delete audit operation for the same actor.',
audit_actor('RequestMethod =~ "DELETE" and Family in ("users","groups","applications","serviceprincipals") and Path matches regex @"^/[^/]+/[^/]+/?$"','Action has_any ("delete","remove")',target=r"""
| extend DeletedTarget=tolower(url_decode(extract(@"^/[^/]+/([^/]+)",1,Path)))
| where isnotempty(DeletedTarget) and (DeletedTarget == TargetId or (Family == "users" and DeletedTarget == TargetUPN))""")+'''
| summarize DeletedPaths=dcount(Path), Paths=make_set(Path,100),arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId,Bucket=bin(TimeGenerated,30m)
| where DeletedPaths>=10''','AuditLogs','Automated offboarding and lifecycle cleanup can be legitimate. Require matched target GUIDs where possible.','Check deleted objects, recovery options, requester and automation ticket.','Graph success plus actor/time audit; not exact per-object matching','P1D',extra=AUDIT,tactics=['Impact'],tech=['T1485'])
R(77,'Unexpected Intune security policy modification','High','Match Graph writes to Intune configuration/compliance/security resource families with nearby Intune audit operation; join normalized actor UPN or application ID via IdentityInfo.',
'''let Intune=IntuneAuditLogs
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
| summarize arg_max(IntuneTime,*) by RequestId''','IntuneAuditLogs;IdentityInfo','Intune Identity format and operation names vary; adapt using real events and confirm result status.','Review affected policy, assignment and device compliance impact.','Normalized identity plus time; heuristic','P14D',extra=IDENTITY,tactics=['DefenseEvasion'],tech=['T1562'])
R(78,'Unexpected remote device management action','High','Detect successful Graph POST for managed device wipe/retire/restart and similar actions; match Intune audit device action by target ID in properties and time.',
'''let Intune=IntuneAuditLogs|where TimeGenerated>=ago(1d)
| where OperationName has_any ("wipe","retire","restart","remote lock","reboot","reset","sync")
| project IntuneTime=TimeGenerated,IntuneAction=OperationName,IntuneActor=Identity,IntuneProperties=Properties,IntuneResult=ResultType;
Success
| where RequestMethod =~ "POST" and Path matches regex @"^/devicemanagement/manageddevices/[^/]+/(wipe|retire|rebootnow|remotelock|resetpasscode|syncdevice|cleanwindowsdevice)(/|$)"
| extend TargetDevice=extract(@"^/devicemanagement/manageddevices/([^/]+)",1,Path), JoinBucket=bin(TimeGenerated,1h)
| join kind=inner (Intune|extend JoinBucket=bin(IntuneTime,1h)) on JoinBucket
| where isnotempty(TargetDevice) and IntuneProperties contains TargetDevice
| where abs(datetime_diff("minute",TimeGenerated,IntuneTime)) <= 30
| summarize arg_max(IntuneTime,*) by RequestId''','IntuneAuditLogs','Routine helpdesk remote actions, especially sync, may be normal. Bucket alignment can miss boundary events; inspect audit coverage.','Verify target device, requestor and action result; accepted HTTP is not device execution proof.','Target/time; audit properties heuristic','P1D',tactics=['Impact'],tech=['T1485'])
R(79,'Graph privileged changes followed by Azure control-plane writes','High','Correlate successful Graph permission/credential/role change to a later Azure control-plane write using actor object or app ID extracted from AzureActivity claims.',
'''let AzureWrites=AzureActivity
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
| summarize arg_min(AzureTime,*) by RequestId''','AzureActivity','Graph and ARM resource tokens differ. Join is entity/time only; Azure operations can be routine and require actual resulting RBAC change confirmation.','Inspect Azure authorization/action, target subscription and prior directory change.','Actor claims/time, not same token','P1D',tactics=['PrivilegeEscalation','Impact'],tech=['T1098'])
R(80,'Graph access from a threat-intelligence IP','High','Match Graph source IP against active, unrevoked, unexpired IP indicators in the current Sentinel threat intelligence table.',
'''let Indicators=ThreatIntelIndicators
| where TimeGenerated>=ago(14d)
| summarize arg_max(TimeGenerated,*) by Id
| where IsActive == true and Revoked != true and IsDeleted != true
| where isnull(ValidFrom) or ValidFrom <= now()
| where isnull(ValidUntil) or ValidUntil > now()
| where ObservableKey has_any ("ipv4","ipv6")
| project TIIP=trim(@"['\\s]",ObservableValue), IndicatorId=Id, IndicatorTags=Tags, ValidUntil
| where isnotempty(TIIP);
Success
| where isnotempty(IPAddress)
| join kind=inner Indicators on $left.IPAddress == $right.TIIP
| summarize arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId,IPAddress,IndicatorId''','ThreatIntelIndicators','Indicator quality, valid time, shared infrastructure and STIX IP normalization need review; latest indicator may predate 14 days.','Check indicator source, confidence and match with sign-in and workload operations.','Exact IP indicator, reputation inference','P14D',tactics=['InitialAccess'],tech=['T1078'])
R(81,'Authorization failures followed by successful API access','High','Find 10+ HTTP 401/403 responses for same actor/app/IP followed by a successful request to the same resource family in 30 minutes.',
'''let Failures=Recent|where ResponseStatusCode in (401,403) and isnotempty(IPAddress) and isnotempty(Family)
| summarize Failures=dcount(RequestId),LastFailure=max(TimeGenerated) by AadTenantId,ActorKey,AppId,IPAddress,Family,Bucket=bin(TimeGenerated,30m)
| where Failures>=10;
Success
| where isnotempty(IPAddress)
| join kind=inner Failures on AadTenantId,ActorKey,AppId,IPAddress,Family
| where TimeGenerated between (LastFailure .. LastFailure+30m)
| summarize arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId,IPAddress,Family,Bucket''',
tune='New deployment retries, expired tokens, least-privilege issues, and rate limits may be common; distinguish 401/403.',triage='Verify identity, grant changes, sign-in and succeeding scope/roles.',tactics=['CredentialAccess'],tech=['T1078'])
R(82,'Abnormal Graph batch API usage','Medium','Count requests grouped under operation IDs and distinguish large numbers of unique batches or subrequests; alert at 10 multi-request batches or 100 subrequests in 30 minutes.',
'''let Batches=Recent
| where isnotempty(OperationId)
| summarize Subrequests=dcount(RequestId),arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId,OperationId,Bucket=bin(TimeGenerated,30m)
| where Subrequests>1 or Path contains "/$batch";
Batches
| summarize BatchCount=dcount(OperationId),TotalSubrequests=sum(Subrequests),arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId,Bucket
| where BatchCount>=10 or TotalSubrequests>=100''',tune='SDK batching is normal; verify batch operation IDs and app baseline.',triage='Inspect each child request ID and actual resource families; parent batch success can hide child failures.',tactics=['Discovery'],tech=['T1087'])
R(83,'Graph API request or response volume spike','Medium','Compare 3-hour request count and response bytes to historical active 3-hour bucket average; trigger fivefold volume increase with absolute floor.',
'''let Hist=G(14d)|where Ok and TimeGenerated < ago(3h)
| summarize N=dcount(RequestId),Bytes=sum(ResponseSizeBytes) by AadTenantId,ActorKey,AppId,Bucket=bin(TimeGenerated,3h)
| summarize AvgN=avg(N),AvgBytes=avg(Bytes),Samples=count() by AadTenantId,ActorKey,AppId|where Samples>=5;
Success
| summarize Requests=dcount(RequestId),ResponseBytes=sum(ResponseSizeBytes),arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId
| join kind=inner Hist on AadTenantId,ActorKey,AppId
| where (Requests>=200 and Requests>=5*AvgN) or (ResponseBytes>=10485760 and ResponseBytes>=5*AvgBytes)''',
tune='Baseline by hourly pattern and workload; API response bytes are not exact exfiltration bytes.',triage='Inspect sensitive endpoints and workload logs; distinguish approved batch job from compromise.',period='P14D',tactics=['Collection'],tech=['T1213'])
R(84,'AI application uses a privileged Graph endpoint','High','Match Graph application ID to configured AI-agent/application inventory and alert when privileged claims accompany a sensitive write or bulk-sensitive read.',
f'''let AIApps={wl("MGAIApps")};
Success
| where {PRIV}
| where ({SENS} or Family in ("applications","serviceprincipals","rolemanagement","identity","policies","security","devicemanagement"))
| extend AIKey=tolower(AppId)
| join kind=inner AIApps on $left.AIKey == $right.WatchKey
| summarize Requests=dcount(RequestId),Writes=countif(IsWrite),arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId,Bucket=bin(TimeGenerated,30m)
| where Writes>0 or Requests>=50''','Watchlist:MGAIApps','Populate approved and discovered AI client app IDs (not display names). Graph logs do not identify prompts or prove AI provenance.','Inspect app owner, grants, requested endpoints and human authorization.','Configured app attribution plus behavior','PT3H',watch='MGAIApps',tactics=['PrivilegeEscalation','Collection'],tech=['T1098','T1213'])
R(85,'Graph throttling or repeated access failures','Low','Identify 30+ throttles or 50+ authentication/service failures within 30 minutes per app/actor; correlate with overall request volume.',
'''Recent
| summarize Total=dcount(RequestId),Throttles=countif(ResponseStatusCode==429),
    Errors=countif(ResponseStatusCode in (401,403) or ResponseStatusCode>=500),arg_max(TimeGenerated,*)
 by AadTenantId,ActorKey,AppId,Bucket=bin(TimeGenerated,30m)
| where Throttles>=30 or Errors>=50
| extend FailureRate=todouble(Throttles+Errors)/max_of(1.0,todouble(Total))''',
tune='Service outages, retry storms and business traffic can trigger; route to app operations unless other compromise signals are present.',triage='Check status distribution, affected client, retry behavior and prior baselines.',tactics=['Discovery'],tech=['T1087'])
# Narrow account status changes to the modified property NEW value (not merely a
# substring that could also be present in oldValue). Keep explicit revoke events.
def status_query(enable):
    status='true' if enable else 'false'
    explicit='Action contains "Enable account"' if enable else '(Action has "Revoke" or Action contains "Disable account")'
    delay='AuditTime' if enable else 'AuditTime + 60m'
    return BASE+AUDIT+f'''let Relevant=Changes
| where TargetType =~ "User" and isnotempty(TargetId)
| mv-expand Property=iff(coalesce(array_length(ChangedProperties),0)>0, ChangedProperties, dynamic([{{}}]))
| extend PropName=tostring(Property.displayName), NewStatus=tolower(tostring(Property.newValue))
| where {explicit} or (Action =~ "Update user" and PropName =~ "AccountEnabled" and NewStatus has "{status}")
| summarize arg_max(AuditTime,*) by AuditId,TargetId;
Success
| where isnotempty(UserId)
| join kind=inner Relevant on $left.UserId == $right.TargetId
| where TimeGenerated between ({delay} .. AuditTime + 1d)
| summarize arg_max(AuditTime,*) by RequestId
'''
RULES[10]['query']=status_query(False)
RULES[47]['query']=status_query(True)

# Strengthen MG65 to require an app not seen reading file resources for the actor during baseline.
r=RULES[64]
r['query']=r['query'].replace('let Relevant = WorkloadAudit', 'let KnownFileApps = G(14d) | where Ok and TimeGenerated < ago(3h) and RequestMethod =~ "GET" and (Path contains "/drive" or Path contains "/sites") | distinct AadTenantId, ActorKey, AppId;\nlet Relevant = WorkloadAudit').replace('| where isnotempty(SignInActivityId)\n| join kind=inner Relevant', '| join kind=leftanti KnownFileApps on AadTenantId, ActorKey, AppId\n| where isnotempty(SignInActivityId)\n| join kind=inner Relevant')
r['title']='Unfamiliar app accesses sensitivity-labelled files'
r['logic']='Match successful file API read to token-linked workload audit with a sensitivity label; require app/actor pair absent from file-read history in prior 14 days.'
r['period']='P14D'
r['tune']='Any nonempty label is broad; filter high-sensitivity label IDs. New integrations and stale baselines can trigger. Validate app and identity ownership.'

from review_rules import BASE as REVIEWED_BASE
# Self-contained tenant-side smoke test using the actual shared KQL classification lines.
cases = r"""// Synthetic input only. Success returns zero rows. A row identifies the failed case.
datatable(RequestUri:string,Expected:string,Mail:bool,Files:bool,Teams:bool)
[
 "https://graph.microsoft.com/v1.0/me/messages?$top=10","/me/messages",true,false,false,
 "https://graph.microsoft.us/BETA/Users/A/CHATS/getAllMessages","/users/a/chats/getallmessages",false,false,true,
 "/v1.0/teams/T/channels/C/messages","/teams/t/channels/c/messages",false,false,true,
 "beta/users/a/teamwork/installedApps","/users/a/teamwork/installedapps",false,false,true,
 "/drives/X/items/Y/content#section","/drives/x/items/y/content",false,true,false,
 "https://graph.microsoft.com/v1.0/shares/ID/driveItem/content","/shares/id/driveitem/content",false,true,false,
 "/me/drive/root:/A%2FB/file.docx:/content","/me/drive/root:/a%2fb/file.docx:/content",false,true,false,
 "/users/x?$filter=/me/messages","/users/x",false,false,false,
 "https://graph.microsoft.com/v1.0/$batch","/$batch",false,false,false
]
| extend UserId="u",ServicePrincipalId="",AppId="",IPAddress="",ResponseStatusCode=200, RequestMethod="GET"
"""
route=REVIEWED_BASE[REVIEWED_BASE.index('    | extend RawPath='):REVIEWED_BASE.index('    | extend IsSensitive=')]
(P/'checks'/'routes.kql').write_text(cases+route+'| where Path != Expected or IsMail != Mail or IsFiles != Files or IsTeams != Teams\n| project RequestUri,Expected,Path,IsMail,IsFiles,IsTeams\n')
from review_rules import review
review(RULES, BASE, AUDIT, OFFICE, IDENTITY, SIGNINS)
from extended_rules import add_extended, CATEGORY
add_extended(RULES)
CATS.append(CATEGORY)

# The following is a shared context enrichment, not an alert predicate. It is
# appended to each detection to create a standalone native correlation query.
CORRELATION = r'''let CorrelationAuth = union isfuzzy=true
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
'''
AUTH_SOURCES=['SigninLogs','AADNonInteractiveUserSignInLogs','AADServicePrincipalSignInLogs','AADManagedIdentitySignInLogs','ADFSSignInLogs']
SOURCELINKS={
 'MicrosoftGraphActivityLogs':'https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs',
 'SigninLogs':'https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs',
 'AADNonInteractiveUserSignInLogs':'https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadnoninteractiveusersigninlogs',
 'AADServicePrincipalSignInLogs':'https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadserviceprincipalsigninlogs',
 'AADManagedIdentitySignInLogs':'https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadmanagedidentitysigninlogs',
 'ADFSSignInLogs':'https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/adfssigninlogs',
 'AuditLogs':'https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs',
 'AADRiskyUsers':'https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadriskyusers',
 'AADRiskyServicePrincipals':'https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadriskyserviceprincipals',
 'OfficeActivity':'https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity',
 'IdentityInfo':'https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/identityinfo',
 'DeviceInfo':'https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/deviceinfo',
 'UrlClickEvents':'https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/urlclickevents',
 'EmailEvents':'https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/emailevents',
 'AlertInfo':'https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/alertinfo',
 'AlertEvidence':'https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/alertevidence',
 'OAuthAppInfo':'https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-oauthappinfo-table',
 'IntuneAuditLogs':'https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/intuneauditlogs',
 'AzureActivity':'https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/azureactivity',
 'ThreatIntelIndicators':'https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/threatintelindicators',
 'AADProvisioningLogs':'https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadprovisioninglogs',
 'AADUserRiskEvents':'https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aaduserriskevents',
 'AADServicePrincipalRiskEvents':'https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadserviceprincipalriskevents',
 'CloudAppEvents':'https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/cloudappevents',
 'BehaviorAnalytics':'https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/behavioranalytics',
 'DeviceNetworkEvents':'https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/devicenetworkevents',
 'DeviceProcessEvents':'https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/deviceprocessevents',
 'SecurityAlert':'https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityalert',
 'SecurityIncident':'https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityincident',

}
EXTRA_LINKS=[
 ('Graph activity overview, costs and delivery limitations','https://learn.microsoft.com/en-us/graph/microsoft-graph-activity-logs-overview'),
 ('Entra linkable identifiers and documented token joins','https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-authentication-track-linkable-identifiers'),
 ('Threat hunting with Microsoft Graph activity logs','https://techcommunity.microsoft.com/blog/microsoftsecurityexperts/hunting-with-microsoft-graph-activity-logs/4234632/'),
 ('Entra application permission audit activities','https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/app-perms-audit-logs'),
 ('Entra audit activities reference','https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities'),
 ('Microsoft Purview audit activity reference','https://learn.microsoft.com/en-us/purview/audit-log-activities'),
 ('Management Activity API AppAccessContext schema','https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-schema'),
 ('App governance native detection examples','https://learn.microsoft.com/en-us/defender-cloud-apps/app-governance-anomaly-detection-alerts'),
 ('Sentinel alertRules resource API (2024-03-01)','https://learn.microsoft.com/en-us/azure/templates/microsoft.securityinsights/2024-03-01/alertrules'),
 ('Scheduled analytics rule configuration','https://learn.microsoft.com/en-us/azure/sentinel/scheduled-rules-overview'),
 ('Handling ingestion delay','https://learn.microsoft.com/en-us/azure/sentinel/ingestion-delay'),
 ('Defender GraphAPIAuditEvents schema','https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-graphapiauditevents-table'),
 ('Defender EntraIdSignInEvents schema','https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-entraidsigninevents-table'),
 ('Defender EntraIdSpnSignInEvents schema','https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-entraidspnsigninevents-table'),
 ('CloudAppEvents schema','https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-cloudappevents-table'),
 ('Global Secure Access traffic','https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/networkaccesstraffic'),
 ('EnrichedMicrosoft365AuditLogs schema','https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/enrichedmicrosoft365auditlogs'),
 ('KQL geo_info_from_ip_address','https://learn.microsoft.com/en-us/kusto/query/geo-info-from-ip-address-function'),
 ('Sentinel entity identifiers','https://learn.microsoft.com/en-us/azure/sentinel/entities-reference'),
 ('Azure CLI Logs query validation','https://learn.microsoft.com/en-us/cli/azure/monitor/log-analytics#az-monitor-log-analytics-query'),
 ('Purview sharing audit target types','https://learn.microsoft.com/en-us/purview/audit-log-sharing'),
 ('Microsoft Sentinel audit grant role reference','https://github.com/Azure/Azure-Sentinel/blob/master/Detections/AuditLogs/ServicePrincipalAssignedAppRoleWithSensitiveAccess.yaml'),
 ('Microsoft Entra Agent ID logs','https://learn.microsoft.com/en-us/entra/agent-id/sign-in-audit-logs-agents'),
 ('Authentication strength combinations action','https://learn.microsoft.com/en-us/graph/api/authenticationstrengthpolicy-updateallowedcombinations'),
 ('GitHub README size limit','https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-readmes'),
]
def write(p,s):
    p.parent.mkdir(parents=True,exist_ok=True)
    p.write_text(s,encoding='utf-8')
def dump(p,obj):write(p,json.dumps(obj,indent=2,ensure_ascii=False)+'\n')
PARAMS={'workspaceName':{'type':'string','metadata':{'description':'Existing Sentinel-enabled Log Analytics workspace name in target resource group.'}},'enabled':{'type':'bool','defaultValue':False,'metadata':{'description':'Keep false until query, dependencies, thresholds and false positives are validated.'}}}
def uuid_for(id):return str(uuid.uuid5(uuid.NAMESPACE_URL,'https://example.invalid/microsoft-graph-detection-pack/v1/'+id))
def resource(r):
    return {'type':'Microsoft.OperationalInsights/workspaces/providers/alertRules',
            'apiVersion':'2024-03-01',
            'name':"[concat(parameters('workspaceName'), '/Microsoft.SecurityInsights/', '"+uuid_for(r['id'])+"')]",
            'kind':'Scheduled',
            'properties':{
                'displayName':f"{r['id']} | {r['title']}",
                'description':f"{r['logic']} Correlation: {r['confidence']}. Tune: {r['tune']}",
                'enabled':"[parameters('enabled')]",
                'severity':r['severity'],
                'query':r['query'],
                'queryFrequency':r['freq'],'queryPeriod':r['period'],
                'triggerOperator':'GreaterThan','triggerThreshold':0,
                'suppressionEnabled':False,'suppressionDuration':'PT5H',
                'tactics':r['tactics'],'techniques':r['techniques'],
                'eventGroupingSettings':{'aggregationKind':'SingleAlert'},
                'incidentConfiguration':{'createIncident':True,'groupingConfiguration':{'enabled':False,'reopenClosedIncident':False,'lookbackDuration':'PT3H','matchingMethod':'AllEntities','groupByEntities':[],'groupByAlertDetails':[],'groupByCustomDetails':[]}},
                'entityMappings':[{'entityType':'Account','fieldMappings':[{'identifier':'AadUserId','columnName':'UserId'},{'identifier':'AadTenantId','columnName':'AadTenantId'}]},
                                  {'entityType':'IP','fieldMappings':[{'identifier':'Address','columnName':'IPAddress'}]}],
                'customDetails':{'AppId':'AppId','ServicePrincipalId':'ServicePrincipalId','RequestId':'RequestId','GraphTenant':'AadTenantId'}
           }}
def template(resources):
    return {'$schema':'https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#','contentVersion':'1.0.0.0','parameters':PARAMS,'resources':resources}
for r in RULES:
    # KQL correlation query: reuse all let declarations and wrap the final
    # result in a materialized tabular variable; do not wrap a block of lets.
    prefix, final = r['query'].rsplit(';\n',1)
    corr = prefix+';\nlet Hits = materialize(\n'+final.strip()+'\n);\n'+CORRELATION
    r['correlation']=corr
    r['filename']=r['id']+'-'+re.sub('[^a-z0-9]+','-',r['title'].lower()).strip('-')
    write(P/'queries'/f"{r['id']}.kql",r['query'])
    write(P/'correlations'/f"{r['id']}.kql",corr)
    dump(P/'templates'/f"{r['id']}.json",template([resource(r)]))
dump(P/'parameters.example.json',{'$schema':'https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#','contentVersion':'1.0.0.0','parameters':{'workspaceName':{'value':'replace-with-workspace-name'},'enabled':{'value':False}}})
manifest=[]
for r in RULES:
    manifest.append({k:v for k,v in r.items() if k not in ('query','correlation')}|{'guid':uuid_for(r['id']),'sources':['MicrosoftGraphActivityLogs']+r['sources'],'detection':f"queries/{r['id']}.kql",'correlation':f"correlations/{r['id']}.kql",'template':f"templates/{r['id']}.json"})
dump(P/'manifest.json',manifest)
for alias,desc in [('MGPriorityIdentities','Add privileged and executive identity object IDs AND normalized mailbox UPNs'),('MGPrivilegedGroups','Add Entra object IDs of groups that are role-assignable or privileged'),('MGAIApps','Add client/application IDs of AI tools and agents; use appId, not service principal object ID'),('MGPublisherRiskApps','Add only reviewed OAuth client application IDs with unverified or otherwise risky publishers from Entra or Defender app governance inventory. Refresh regularly; absence does not mean unverified.'),('MGApprovedSubscriptionApps','Add approved client app IDs for Graph notification subscriptions'),('MGEmergencyAccounts','Add emergency access user Entra object IDs only'),('MGAgentIdentities','Add reviewed agent application and service principal OBJECT IDs; not client IDs')]:
    write(P/'watchlists'/f'{alias}.csv','Key,Description\n00000000-0000-0000-0000-000000000000,EXAMPLE ONLY - replace or remove before import\n')
    write(P/'watchlists'/f'{alias}.md',f'# {alias}\n\n{desc}. Set **Key** as the Sentinel watchlist search key. Remove the dummy entry. No rule is enabled by importing this file. Placeholder zero GUIDs are never matched by the rules.\n')

# Documentation. Each rule links to self-contained detection, correlation and ARM files.
header='''# Microsoft Graph activity logs — detection engineering pack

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

'''
readme=[header]
for catname in CATS:
    readme.append(f'### {catname}\n\n')
    readme.append(' · '.join(f"[{r['id']}](#{r['id'].lower()})" for r in RULES if r['category']==catname)+'\n\n')
    for r in RULES:
        if r['category']!=catname:continue
        id=r['id']; src=['MicrosoftGraphActivityLogs']+r['sources']
        source_md=', '.join(f'[{s}]({SOURCELINKS[s]})' if s in SOURCELINKS else f'`{s}`' for s in src)
        readme.append(f'''<a id="{id.lower()}"></a>
#### {id} — {r['title']}

- **Severity / schedule:** {r['severity']} | frequency `{r['freq']}` | query period `{r['period']}` | disabled by default.
- **ATT&CK:** {', '.join(r['tactics']) or 'Context dependent'}; {', '.join(r['techniques']) or 'No technique asserted'} (indicative).
- **Detection dependencies:** {source_md}.
- **Evidence and correlation confidence:** {r['confidence']}.
- **Detection rationale:** {r['logic']}
- **Tuning / false positives / coverage:** {r['tune']}
- **Analyst investigation:** {r['triage']}
- **Files:** [ARM JSON](templates/{id}.json) · [Detection KQL](queries/{id}.kql) · [Native authentication correlation KQL](correlations/{id}.kql).

''')
readme.append('''## Additional native correlation pivots

### A. Shared authentication enrichment used in every per-rule correlation file

The complete `correlations/MGxx.kql` files contain the detection's let declarations followed by its final pipeline wrapped in `let Hits = materialize(...);` and then the native token join below. Paste a complete file to execute it. This block alone expects Hits to exist.

```kusto
'''+CORRELATION+'''```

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

''')
for title,url in EXTRA_LINKS:readme.append(f'- [{title}]({url})\n')
readme.append('\n### Table references\n\n')
for title,url in SOURCELINKS.items():readme.append(f'- [{title}]({url})\n')
readme.append('\n### Validation statement\n\nLocal checks verify inventory, deterministic IDs, JSON structure, template/query equivalence, dependency declarations, schedules, disabled defaults, lexical balance, documented column contracts for 28 Azure Monitor tables, and synthetic route/permission/regression assertions. GitHub Actions also uses Microsoft.Azure.Kusto.Language to check syntax and column references against 34 typed table schemas. The watchlist helper is modeled with SearchKey. These checks do not execute KQL. They do not replace Azure ARM validation, Kusto compilation, connector/licensing checks or tenant execution. No live environment was accessed. See validation-report.txt.\n')
write(P/'README.md',''.join(readme))
# Retain the old documentation path as a small redirect for existing links.
write(P/'docs'/'CORRELATION-CATALOG.md',
      '# Correlation catalogue moved\n\n'
      'All 100 explanations and native correlation query links are now in the '
      '[single detection catalogue](../README.md#rule-catalogue-and-kql-links). '
      'Open [all 100 query pairs](COVERAGE.md#matrix), [additional hunts](../pivots/README.md) or [correlations/](../correlations/). Run python3 export_pack.py --format markdown for a full portable copy.\n')
