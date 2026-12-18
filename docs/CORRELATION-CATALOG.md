# Complete authentication correlation catalogue

Return to the [detection catalogue](../README.md). Each example reproduces the corresponding detection and adds exact token authentication context. No rules are enabled here.

## MG01 — Same access token used from multiple IPs

[Standalone query](../correlations/MG01.kql) · [Detection](../README.md#mg01)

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
let Hits = materialize(
Success
| where isnotempty(SignInActivityId) and isnotempty(IPAddress)
| summarize IPCount=dcount(NormalizedIP), IPs=make_set(NormalizedIP,50),
    arg_max(TimeGenerated, *) by AadTenantId, SignInActivityId, Bucket=bin(TimeGenerated,30m)
| where IPCount >= 2
);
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

## MG02 — Graph IP differs from token issuance IP

[Standalone query](../correlations/MG02.kql) · [Detection](../README.md#mg02)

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
let Hits = materialize(
Success
| where isnotempty(SignInActivityId)
| join kind=inner Auth on $left.SignInActivityId == $right.TokenKey
| where TimeGenerated >= AuthTime - 5m
| where isnotempty(IPAddress) and isnotempty(AuthIP) and NormalizedIP != coalesce(tostring(parse_ipv6(AuthIP)),AuthIP)
);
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

## MG03 — Same token observed in multiple countries

[Standalone query](../correlations/MG03.kql) · [Detection](../README.md#mg03)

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
let Hits = materialize(
Success
| where isnotempty(SignInActivityId) and isnotempty(IPAddress)
| extend Country=tostring(geo_info_from_ip_address(IPAddress).country)
| where isnotempty(Country)
| summarize Countries=make_set(Country,20), CountryCount=dcount(Country),
    IPs=make_set(IPAddress,50), arg_max(TimeGenerated, *) by AadTenantId, SignInActivityId, Bucket=bin(TimeGenerated,30m)
| where CountryCount >= 2
);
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

## MG04 — Same session exhibits unusual client characteristics

[Standalone query](../correlations/MG04.kql) · [Detection](../README.md#mg04)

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
let Hits = materialize(
Success
| where isnotempty(SessionId) and isnotempty(IPAddress) and isnotempty(UserAgent)
| summarize IPs=make_set(NormalizedIP,50), Agents=make_set(UserAgent,30),
    IPCount=dcount(NormalizedIP), AgentCount=dcount(UserAgent), arg_max(TimeGenerated, *)
    by AadTenantId, SessionId, ActorKey, AppId, Bucket=bin(TimeGenerated,30m)
| where IPCount >= 2 and AgentCount >= 2
);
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

## MG05 — Risky sign-in followed by Graph access

[Standalone query](../correlations/MG05.kql) · [Detection](../README.md#mg05)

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
let Hits = materialize(
Success
| where isnotempty(SignInActivityId)
| join kind=inner RiskAuth on $left.SignInActivityId == $right.RiskToken
| where TimeGenerated >= RiskTime - 5m
);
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

## MG06 — Risky user accessing sensitive resources

[Standalone query](../correlations/MG06.kql) · [Detection](../README.md#mg06)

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
let Hits = materialize(
Success
| where IsSensitive and isnotempty(UserId)
| join kind=inner Risk on $left.UserId == $right.RiskUser
);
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

## MG07 — New IP address for established actor and app

[Standalone query](../correlations/MG07.kql) · [Detection](../README.md#mg07)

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
let Hits = materialize(
Success
| where isnotempty(IPAddress)
| join kind=inner Established on AadTenantId,ActorKey,AppId
| join kind=leftanti Known on AadTenantId,ActorKey,AppId,NormalizedIP
| summarize arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId,IPAddress
);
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

## MG08 — Unfamiliar device accessing sensitive resources

[Standalone query](../correlations/MG08.kql) · [Detection](../README.md#mg08)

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
let Hits = materialize(
Success
| where IsSensitive and isnotempty(DeviceId)
| join kind=inner Existing on AadTenantId,ActorKey,AppId
| join kind=leftanti Known on AadTenantId,ActorKey,AppId,DeviceId
| join kind=leftouter Devices on $left.DeviceId == $right.EntraDevice
);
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

## MG09 — Phishing click followed by Graph access

[Standalone query](../correlations/MG09.kql) · [Detection](../README.md#mg09)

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
let Hits = materialize(
Success
| where IsSensitive and isnotempty(UserId)
| join kind=inner UserClicks on $left.UserId == $right.IdentityId
| where TimeGenerated between (ClickTime .. ClickTime + 6h)
| summarize arg_max(ClickTime,*) by RequestId
);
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

## MG10 — Token theft alert followed by Graph access

[Standalone query](../correlations/MG10.kql) · [Detection](../README.md#mg10)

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
let Hits = materialize(
Success
| where isnotempty(UserId)
| join kind=inner Impacted on $left.UserId == $right.AlertUser
| where TimeGenerated between (AlertTime - 1h .. AlertTime + 6h)
| summarize arg_max(AlertTime,*) by RequestId
);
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

## MG11 — Pre-revocation token accesses Graph after grace period

[Standalone query](../correlations/MG11.kql) · [Detection](../README.md#mg11)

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
let Hits = materialize(
Success
| where isnotempty(UserId) and isnotnull(TokenIssuedAt)
| join kind=inner StateEvents on $left.UserId == $right.TargetId
| where AuditTime <= TimeGenerated
| summarize arg_max(AuditTime,*) by RequestId
| where StateAction in ("Disabled","Revoked") and TimeGenerated between (AuditTime+60m .. AuditTime+1d) and TokenIssuedAt < AuditTime
);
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

## MG12 — New user-agent for established app

[Standalone query](../correlations/MG12.kql) · [Detection](../README.md#mg12)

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
let Hits = materialize(
Success
| where isnotempty(UserAgent)
| join kind=inner Established on AadTenantId,ActorKey,AppId
| join kind=leftanti Known on AadTenantId,ActorKey,AppId,UserAgent
| summarize arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId,UserAgent
);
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

## MG13 — New OAuth consent followed by sensitive Graph access

[Standalone query](../correlations/MG13.kql) · [Detection](../README.md#mg13)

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
let Hits = materialize(
Success
| where (IsSensitive) and isnotempty(ServicePrincipalId)
| extend ClientSP=tolower(ServicePrincipalId)
| join kind=inner EligibleGrants on $left.ClientSP == $right.GrantClientId
| where TimeGenerated between (GrantTime .. GrantTime+1d)
| summarize arg_max(GrantTime,*) by RequestId
);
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

## MG14 — New service principal accesses data

[Standalone query](../correlations/MG14.kql) · [Detection](../README.md#mg14)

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
let Hits = materialize(
Success
| where (IsSensitive) and isnotempty(ServicePrincipalId)
| extend GraphTarget=tolower(ServicePrincipalId)
| join kind=inner Relevant on $left.GraphTarget == $right.TargetId
| where TimeGenerated between (AuditTime .. (AuditTime + 1440m))
| summarize arg_max(AuditTime, *) by RequestId
);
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

## MG15 — Admin consent followed by high-volume data access

[Standalone query](../correlations/MG15.kql) · [Detection](../README.md#mg15)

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
let Hits = materialize(
Success
| where (IsSensitive) and isnotempty(ServicePrincipalId)
| extend ClientSP=tolower(ServicePrincipalId)
| join kind=inner EligibleGrants on $left.ClientSP == $right.GrantClientId
| where TimeGenerated between (GrantTime .. GrantTime+1d)
| summarize arg_max(GrantTime,*) by RequestId
| summarize Requests=dcount(RequestId), Bytes=sum(ResponseSizeBytes),arg_max(TimeGenerated,*) by AadTenantId,ServicePrincipalId,AppId,GrantId
| where Requests>=100
);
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

## MG16 — New application secret used for Graph access

[Standalone query](../correlations/MG16.kql) · [Detection](../README.md#mg16)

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
let Hits = materialize(
Success
| where isnotempty(SignInActivityId)
| join kind=inner TokenCreds on $left.SignInActivityId == $right.AuthToken
| where TimeGenerated >= AuthTime - 5m
| summarize arg_max(ChangeTime,*) by RequestId
);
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

## MG17 — New application certificate used for Graph access

[Standalone query](../correlations/MG17.kql) · [Detection](../README.md#mg17)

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
let Hits = materialize(
Success
| where isnotempty(SignInActivityId)
| join kind=inner TokenCreds on $left.SignInActivityId == $right.AuthToken
| where TimeGenerated >= AuthTime - 5m
| summarize arg_max(ChangeTime,*) by RequestId
);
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

## MG18 — Service principal owner change followed by data access

[Standalone query](../correlations/MG18.kql) · [Detection](../README.md#mg18)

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
let Hits = materialize(
Success
| where (IsSensitive) and isnotempty(ServicePrincipalId)
| extend GraphTarget=tolower(ServicePrincipalId)
| join kind=inner Relevant on $left.GraphTarget == $right.TargetId
| where TimeGenerated between (AuditTime .. (AuditTime + 1440m))
| summarize arg_max(AuditTime, *) by RequestId
);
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

## MG19 — Dormant application resumes activity

[Standalone query](../correlations/MG19.kql) · [Detection](../README.md#mg19)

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
let Hits = materialize(
Success
| where isnotempty(AppId)
| join kind=inner Older on AadTenantId,AppId
| join kind=leftanti RecentHistory on AadTenantId,AppId
| summarize arg_max(TimeGenerated,*) by AadTenantId,AppId
);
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

## MG20 — New high-impact permission claims for application

[Standalone query](../correlations/MG20.kql) · [Detection](../README.md#mg20)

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
let Hits = materialize(
Perms(3h)
| where Permission in ("directory.readwrite.all","approleassignment.readwrite.all","application.readwrite.all","rolemanagement.readwrite.directory","policy.readwrite.conditionalaccess","mail.readwrite","files.readwrite.all","userauthenticationmethod.readwrite.all")
| join kind=inner KnownApps on AadTenantId,AppId
| join kind=leftanti Known on AadTenantId,AppId,Permission
| summarize arg_max(TimeGenerated,*) by AadTenantId,AppId,Permission
);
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

## MG21 — Risky service principal accessing protected data

[Standalone query](../correlations/MG21.kql) · [Detection](../README.md#mg21)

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
let Hits = materialize(
Success
| where IsSensitive and isnotempty(ServicePrincipalId)
| join kind=inner RiskSP on $left.ServicePrincipalId == $right.RiskId
);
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

## MG22 — Unfamiliar app accesses priority mailbox

[Standalone query](../correlations/MG22.kql) · [Detection](../README.md#mg22)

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
let Hits = materialize(
Success
| where RequestMethod =~ "GET" and IsMail and (Path contains "/messages" or Path contains "/mailfolders")
| extend MailboxKey=tolower(iff(Path startswith "/me/",UserId,TargetUser))
| join kind=inner Priority on $left.MailboxKey == $right.WatchKey
| join kind=leftanti Known on AadTenantId,AppId,MailboxKey
| summarize arg_max(TimeGenerated,*) by AadTenantId,AppId,MailboxKey
);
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

## MG23 — Application-only API call volume spike

[Standalone query](../correlations/MG23.kql) · [Detection](../README.md#mg23)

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
let Hits = materialize(
Success
| where isempty(UserId) and isnotempty(ServicePrincipalId)
| summarize Requests=dcount(RequestId), arg_max(TimeGenerated,*) by AadTenantId,ServicePrincipalId,AppId
| join kind=inner History on AadTenantId,ServicePrincipalId,AppId
| where Requests >= 100 and Requests >= 5*Avg
);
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

## MG24 — Managed identity accesses a new Graph resource family

[Standalone query](../correlations/MG24.kql) · [Detection](../README.md#mg24)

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
let Hits = materialize(
Success
| where isnotempty(SignInActivityId) and isnotempty(Family) and isnotempty(ServicePrincipalId)
| join kind=inner MI on $left.SignInActivityId == $right.MIKey
| where TimeGenerated >= MITime-5m
| join kind=inner Known on AadTenantId,ServicePrincipalId
| join kind=leftanti Seen on AadTenantId,ServicePrincipalId,Family
| summarize arg_max(TimeGenerated,*) by AadTenantId,ServicePrincipalId,Family
);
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

## MG25 — Publisher-risk application accesses sensitive resources

[Standalone query](../correlations/MG25.kql) · [Detection](../README.md#mg25)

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
let Hits = materialize(
Success
| where IsSensitive
| extend InventoryApp=tolower(AppId)
| join kind=inner PublisherRisk on InventoryApp
| summarize arg_max(TimeGenerated,*) by AadTenantId,AppId,ActorKey
);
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

## MG26 — Authentication method change for an established app

[Standalone query](../correlations/MG26.kql) · [Detection](../README.md#mg26)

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
let Hits = materialize(
Success
| where isnotempty(ServicePrincipalId) and isnotnull(ClientAuthMethod)
| join kind=inner Known on AadTenantId,AppId,ServicePrincipalId
| join kind=leftanti Old on AadTenantId,AppId,ServicePrincipalId,ClientAuthMethod
| summarize arg_max(TimeGenerated,*) by AadTenantId,AppId,ServicePrincipalId,ClientAuthMethod
);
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

## MG27 — Mass user enumeration

[Standalone query](../correlations/MG27.kql) · [Detection](../README.md#mg27)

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
let Hits = materialize(
Success
| where RequestMethod =~ "GET" and (Family == "users" and Path matches regex @"^/users(/[^/]+(/(memberof|transitivememberof|manager|directreports|ownedobjects))?)?/?$")
| summarize Requests=dcount(RequestId), arg_max(TimeGenerated, *) by AadTenantId, ActorKey, AppId, Bucket=bin(TimeGenerated, 30m)
| where Requests >= 80
);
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

## MG28 — Mass group enumeration

[Standalone query](../correlations/MG28.kql) · [Detection](../README.md#mg28)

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
let Hits = materialize(
Success
| where RequestMethod =~ "GET" and (Family == "groups" and Path matches regex @"^/groups(/[^/]+(/(members|transitivemembers|owners|memberof|transitivememberof))?)?/?$")
| summarize Requests=dcount(RequestId), arg_max(TimeGenerated, *) by AadTenantId, ActorKey, AppId, Bucket=bin(TimeGenerated, 30m)
| where Requests >= 60
);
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

## MG29 — Directory role enumeration

[Standalone query](../correlations/MG29.kql) · [Detection](../README.md#mg29)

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
let Hits = materialize(
Success
| where RequestMethod =~ "GET" and (Family in ("directoryroles","rolemanagement"))
| summarize Requests=dcount(RequestId), arg_max(TimeGenerated, *) by AadTenantId, ActorKey, AppId, Bucket=bin(TimeGenerated, 30m)
| where Requests >= 30
);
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

## MG30 — Application registration discovery

[Standalone query](../correlations/MG30.kql) · [Detection](../README.md#mg30)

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
let Hits = materialize(
Success
| where RequestMethod =~ "GET" and (Family == "applications")
| summarize Requests=dcount(RequestId), arg_max(TimeGenerated, *) by AadTenantId, ActorKey, AppId, Bucket=bin(TimeGenerated, 30m)
| where Requests >= 50
);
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

## MG31 — Service principal discovery

[Standalone query](../correlations/MG31.kql) · [Detection](../README.md#mg31)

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
let Hits = materialize(
Success
| where RequestMethod =~ "GET" and (Family == "serviceprincipals" and Path !contains "/approleassignments")
| summarize Requests=dcount(RequestId), arg_max(TimeGenerated, *) by AadTenantId, ActorKey, AppId, Bucket=bin(TimeGenerated, 30m)
| where Requests >= 50
);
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

## MG32 — OAuth grant enumeration

[Standalone query](../correlations/MG32.kql) · [Detection](../README.md#mg32)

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
let Hits = materialize(
Success
| where RequestMethod =~ "GET" and (Family == "oauth2permissiongrants")
| summarize Requests=dcount(RequestId), arg_max(TimeGenerated, *) by AadTenantId, ActorKey, AppId, Bucket=bin(TimeGenerated, 30m)
| where Requests >= 25
);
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

## MG33 — Application role assignment enumeration

[Standalone query](../correlations/MG33.kql) · [Detection](../README.md#mg33)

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
let Hits = materialize(
Success
| where RequestMethod =~ "GET" and (Path matches regex @"(^|/)approleassign(edto|ments)(/|$)")
| summarize Requests=dcount(RequestId), arg_max(TimeGenerated, *) by AadTenantId, ActorKey, AppId, Bucket=bin(TimeGenerated, 30m)
| where Requests >= 25
);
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

## MG34 — Conditional Access policy discovery

[Standalone query](../correlations/MG34.kql) · [Detection](../README.md#mg34)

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
let Hits = materialize(
Success
| where RequestMethod =~ "GET" and (Path startswith "/identity/conditionalaccess")
| summarize Requests=dcount(RequestId), arg_max(TimeGenerated, *) by AadTenantId, ActorKey, AppId, Bucket=bin(TimeGenerated, 30m)
| where Requests >= 20
);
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

## MG35 — Managed or directory device enumeration

[Standalone query](../correlations/MG35.kql) · [Detection](../README.md#mg35)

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
let Hits = materialize(
Success
| where RequestMethod =~ "GET" and (Family in ("devices","devicemanagement"))
| summarize Requests=dcount(RequestId), arg_max(TimeGenerated, *) by AadTenantId, ActorKey, AppId, Bucket=bin(TimeGenerated, 30m)
| where Requests >= 70
);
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

## MG36 — Authentication method discovery across users

[Standalone query](../correlations/MG36.kql) · [Detection](../README.md#mg36)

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
let Hits = materialize(
Success
| where RequestMethod =~ "GET" and (Path matches regex @"^/users/[^/]+/authentication(/|$)")
| summarize TargetUsers=dcount(TargetUser), arg_max(TimeGenerated, *) by AadTenantId, ActorKey, AppId, Bucket=bin(TimeGenerated, 30m)
| where TargetUsers >= 10
);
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

## MG37 — Security incident or alert discovery

[Standalone query](../correlations/MG37.kql) · [Detection](../README.md#mg37)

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
let Hits = materialize(
Success
| where RequestMethod =~ "GET" and Family=="security" and Path matches regex @"(/incidents|/alerts|/alerts_v2)(/|$)"
| join kind=leftanti KnownSecurityReaders on AadTenantId,ActorKey,AppId
| summarize Requests=dcount(RequestId),arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId,Bucket=bin(TimeGenerated,30m)
| where Requests>=20
);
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

## MG38 — Multiple directory resource families enumerated

[Standalone query](../correlations/MG38.kql) · [Detection](../README.md#mg38)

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
let Hits = materialize(
Success
| where RequestMethod =~ "GET" and Family in ("users","groups","directoryroles","rolemanagement","applications","serviceprincipals","oauth2permissiongrants","devices","identity")
| summarize Families=make_set(Family,20), FamilyCount=dcount(Family), Requests=dcount(RequestId), arg_max(TimeGenerated,*)
 by AadTenantId,ActorKey,AppId,Bucket=bin(TimeGenerated,30m)
| where FamilyCount >= 5 and Requests >= 50
);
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

## MG39 — Privileged directory role assignment

[Standalone query](../correlations/MG39.kql) · [Detection](../README.md#mg39)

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
let Hits = materialize(
Success
| where IsWrite and (Path startswith "/directoryroles" or Path startswith "/rolemanagement/directory")
| extend GraphActor=tolower(coalesce(UserId,ServicePrincipalId,AppId))
| join kind=inner Relevant on $left.GraphActor == $right.AuditActor
| where abs(datetime_diff("minute", TimeGenerated, AuditTime)) <= 30
| summarize arg_min(AuditTime, *) by RequestId
);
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

## MG40 — Privileged role-assignable group membership change

[Standalone query](../correlations/MG40.kql) · [Detection](../README.md#mg40)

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
let Hits = materialize(
Success
| where IsWrite and Path matches regex @"^/groups/[^/]+/members(/|$)"
| extend GroupId=extract(@"^/groups/([^/]+)",1,Path), GraphActor=tolower(coalesce(UserId,ServicePrincipalId,AppId))
| join kind=inner Relevant on $left.GroupId == $right.TargetId
| where isnotempty(GraphActor) and GraphActor == AuditActor and abs(datetime_diff("minute",TimeGenerated,AuditTime)) <= 30
| summarize arg_max(AuditTime,*) by RequestId
);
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

## MG41 — Unexpected PIM eligibility or activation

[Standalone query](../correlations/MG41.kql) · [Detection](../README.md#mg41)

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
let Hits = materialize(
Success
| where IsWrite and (Path startswith "/directoryroles" or Path startswith "/rolemanagement/directory")
| extend GraphActor=tolower(coalesce(UserId,ServicePrincipalId,AppId))
| join kind=inner Relevant on $left.GraphActor == $right.AuditActor
| where abs(datetime_diff("minute", TimeGenerated, AuditTime)) <= 30
| summarize arg_min(AuditTime, *) by RequestId
);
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

## MG42 — High-impact app permission grant

[Standalone query](../correlations/MG42.kql) · [Detection](../README.md#mg42)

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
let Hits = materialize(
Success
| where IsWrite and (Path contains "/approleassignments" or Path contains "/approleassignedto" or Family=="oauth2permissiongrants")
| join kind=inner HighImpact on $left.ActorKey==$right.GrantActor
| where abs(datetime_diff("minute",TimeGenerated,GrantTime))<=30
| summarize arg_max(GrantTime,*) by RequestId
);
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

## MG43 — Unexpected user account creation

[Standalone query](../correlations/MG43.kql) · [Detection](../README.md#mg43)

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
let Hits = materialize(
Success
| where RequestMethod =~ "POST" and Path in ("/users","/users/")
| extend GraphActor=tolower(coalesce(UserId,ServicePrincipalId,AppId))
| join kind=inner Relevant on $left.GraphActor == $right.AuditActor
| where abs(datetime_diff("minute", TimeGenerated, AuditTime)) <= 30
| summarize arg_min(AuditTime, *) by RequestId
);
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

## MG44 — Guest invitation followed by sensitive resource access

[Standalone query](../correlations/MG44.kql) · [Detection](../README.md#mg44)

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
let Hits = materialize(
Success
| where IsSensitive
| extend GraphTarget=tolower(UserId)
| join kind=inner Relevant on $left.GraphTarget == $right.TargetId
| where TimeGenerated between (AuditTime .. (AuditTime + 1440m))
| summarize arg_max(AuditTime, *) by RequestId
);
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

## MG45 — Unexpected user password or credential reset

[Standalone query](../correlations/MG45.kql) · [Detection](../README.md#mg45)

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
let Hits = materialize(
Success
| where IsWrite and (Path contains "/resetpassword" or Path matches regex @"^/users/[^/]+/?$")
| extend GraphActor=tolower(coalesce(UserId,ServicePrincipalId,AppId))
| join kind=inner Relevant on $left.GraphActor == $right.AuditActor
| where abs(datetime_diff("minute", TimeGenerated, AuditTime)) <= 30
| summarize arg_min(AuditTime, *) by RequestId
);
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

## MG46 — MFA method registration for priority identity

[Standalone query](../correlations/MG46.kql) · [Detection](../README.md#mg46)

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
let Hits = materialize(
Success
| where IsWrite and (Path matches regex @"^/(users/[^/]+|me)/authentication(/|$)")
| extend GraphActor=tolower(coalesce(UserId,ServicePrincipalId,AppId))
| join kind=inner Relevant on $left.GraphActor == $right.AuditActor
| where abs(datetime_diff("minute", TimeGenerated, AuditTime)) <= 30
| summarize arg_min(AuditTime, *) by RequestId
);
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

## MG47 — Authentication method removed or replaced

[Standalone query](../correlations/MG47.kql) · [Detection](../README.md#mg47)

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
let Hits = materialize(
Success
| where IsWrite and (Path matches regex @"^/(users/[^/]+|me)/authentication(/|$)")
| extend GraphActor=tolower(coalesce(UserId,ServicePrincipalId,AppId))
| join kind=inner Relevant on $left.GraphActor == $right.AuditActor
| where abs(datetime_diff("minute", TimeGenerated, AuditTime)) <= 30
| summarize arg_min(AuditTime, *) by RequestId
);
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

## MG48 — Re-enabled user performs Graph access

[Standalone query](../correlations/MG48.kql) · [Detection](../README.md#mg48)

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
let Hits = materialize(
Success
| where isnotempty(UserId) and isnotnull(TokenIssuedAt)
| join kind=inner StateEvents on $left.UserId==$right.TargetId
| where AuditTime <= TimeGenerated
| summarize arg_max(AuditTime,*) by RequestId
| where StateAction=="Enabled" and TimeGenerated between (AuditTime .. AuditTime+1d) and TokenIssuedAt >= AuditTime
);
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

## MG49 — Federated identity credential changed

[Standalone query](../correlations/MG49.kql) · [Detection](../README.md#mg49)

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
let Hits = materialize(
Success
| where IsWrite and Path contains "/federatedidentitycredentials"
| extend GraphActor=tolower(coalesce(UserId,ServicePrincipalId,AppId))
| join kind=inner Relevant on $left.GraphActor == $right.AuditActor
| where abs(datetime_diff("minute", TimeGenerated, AuditTime)) <= 30
| summarize arg_min(AuditTime, *) by RequestId
);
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

## MG50 — Application redirect or federation settings changed

[Standalone query](../correlations/MG50.kql) · [Detection](../README.md#mg50)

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
let Hits = materialize(
Success
| where IsWrite and (Family=="applications" or Path contains "/federationconfiguration")
| extend GraphActor=tolower(coalesce(UserId,ServicePrincipalId,AppId))
| join kind=inner Relevant on $left.GraphActor == $right.AuditActor
| where abs(datetime_diff("minute", TimeGenerated, AuditTime)) <= 30
| summarize arg_min(AuditTime, *) by RequestId
);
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

## MG51 — Mass mailbox reading

[Standalone query](../correlations/MG51.kql) · [Detection](../README.md#mg51)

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
let Hits = materialize(
GraphHits
| join kind=leftouter Evidence on AadTenantId,RequestId
| extend HasWorkloadEvidence=isnotnull(LatestWorkTime)
| summarize Requests=dcount(RequestId), MatchedGraphRequests=dcountif(RequestId,HasWorkloadEvidence), arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId,Bucket=bin(TimeGenerated,1h)
| where Requests>=100
);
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

## MG52 — One app accesses multiple mailboxes

[Standalone query](../correlations/MG52.kql) · [Detection](../README.md#mg52)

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
let Hits = materialize(
GraphHits
| join kind=leftouter Evidence on AadTenantId,RequestId
| extend HasWorkloadEvidence=isnotnull(LatestWorkTime)
| summarize MailboxCount=dcount(MailboxKey), MatchedGraphRequests=dcountif(RequestId,HasWorkloadEvidence), arg_max(TimeGenerated,*), MailboxKeys=make_set(MailboxKey,50) by AadTenantId,ActorKey,AppId,Bucket=bin(TimeGenerated,1h)
| where MailboxCount>=10
);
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

## MG53 — Unusual mailbox search activity

[Standalone query](../correlations/MG53.kql) · [Detection](../README.md#mg53)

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
let Hits = materialize(
GraphHits
| join kind=leftouter Evidence on AadTenantId,RequestId
| extend HasWorkloadEvidence=isnotnull(LatestWorkTime)
| summarize Requests=dcount(RequestId), MatchedGraphRequests=dcountif(RequestId,HasWorkloadEvidence), arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId,Bucket=bin(TimeGenerated,1h)
| where Requests>=30
);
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

## MG54 — High-volume mailbox attachment retrieval

[Standalone query](../correlations/MG54.kql) · [Detection](../README.md#mg54)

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
let Hits = materialize(
GraphHits
| join kind=leftouter Evidence on AadTenantId,RequestId
| extend HasWorkloadEvidence=isnotnull(LatestWorkTime)
| summarize Requests=dcount(RequestId), MatchedGraphRequests=dcountif(RequestId,HasWorkloadEvidence), arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId,Bucket=bin(TimeGenerated,1h)
| where Requests>=50
);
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

## MG55 — Unexpected inbox rule creation or modification

[Standalone query](../correlations/MG55.kql) · [Detection](../README.md#mg55)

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
let Hits = materialize(
GraphHits
| join kind=leftouter Evidence on AadTenantId,RequestId
| extend HasWorkloadEvidence=isnotnull(LatestWorkTime)
);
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

## MG56 — Mailbox forwarding behavior

[Standalone query](../correlations/MG56.kql) · [Detection](../README.md#mg56)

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
let Hits = materialize(
Success
| where IsWrite and IsMail and (Path contains "/messagerules" or Path contains "/mailboxsettings")
| where isnotempty(SignInActivityId)
| join kind=inner Relevant on $left.SignInActivityId == $right.WorkToken
| where (isempty(WorkTenant) or isempty(AadTenantId) or WorkTenant =~ AadTenantId) and abs(datetime_diff("minute", TimeGenerated, WorkTime)) <= 60
| summarize arg_max(WorkTime, *) by RequestId
);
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

## MG57 — Mass email sending with outgoing email evidence

[Standalone query](../correlations/MG57.kql) · [Detection](../README.md#mg57)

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
let Hits = materialize(
Success
| where RequestMethod =~ "POST" and IsMail and Path matches regex @"(/sendmail|/send|/reply|/replyall|/forward)(/|$)" and isnotempty(UserId)
| summarize Requests=dcount(RequestId),arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId,Bucket=bin(TimeGenerated,1h)
| where Requests>=30
| join kind=inner Senders on $left.UserId == $right.IdentityId
| join kind=inner Outgoing on $left.UPN == $right.Sender, Bucket
| where MailCount>=20
);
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

## MG58 — Suspicious OAuth consent followed by sending email

[Standalone query](../correlations/MG58.kql) · [Detection](../README.md#mg58)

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
let Hits = materialize(
GrantHits
| join kind=leftouter Sends on AadTenantId,RequestId
| extend RelatedSendAudit=isnotnull(LastSendAudit)
);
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

## MG59 — Mass message deletion or movement

[Standalone query](../correlations/MG59.kql) · [Detection](../README.md#mg59)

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
let Hits = materialize(
GraphHits
| join kind=leftouter Evidence on AadTenantId,RequestId
| extend HasWorkloadEvidence=isnotnull(LatestWorkTime)
| summarize Requests=dcount(RequestId), MatchedGraphRequests=dcountif(RequestId,HasWorkloadEvidence), arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId,Bucket=bin(TimeGenerated,1h)
| where Requests>=50
);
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

## MG60 — Mailbox settings changed unexpectedly

[Standalone query](../correlations/MG60.kql) · [Detection](../README.md#mg60)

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
let Hits = materialize(
GraphHits
| join kind=leftouter Evidence on AadTenantId,RequestId
| extend HasWorkloadEvidence=isnotnull(LatestWorkTime)
);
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

## MG61 — Priority mailbox access with native workload evidence

[Standalone query](../correlations/MG61.kql) · [Detection](../README.md#mg61)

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
let Hits = materialize(
Success
| where RequestMethod =~ "GET" and IsMail and (Path contains "/messages" or Path contains "/mailfolders") and isnotempty(SignInActivityId)
| join kind=inner Relevant on $left.SignInActivityId == $right.WorkToken
| where (isempty(WorkTenant) or isempty(AadTenantId) or WorkTenant =~ AadTenantId) and abs(datetime_diff("minute",TimeGenerated,WorkTime)) <= 60
| summarize arg_max(WorkTime,*) by RequestId
);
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

## MG62 — Contact or calendar data collection

[Standalone query](../correlations/MG62.kql) · [Detection](../README.md#mg62)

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
let Hits = materialize(
GraphHits
| join kind=leftouter Evidence on AadTenantId,RequestId
| extend HasWorkloadEvidence=isnotnull(LatestWorkTime)
| summarize Requests=dcount(RequestId), MatchedGraphRequests=dcountif(RequestId,HasWorkloadEvidence), arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId,Bucket=bin(TimeGenerated,1h)
| where Requests>=100
);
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

## MG63 — Mass SharePoint or OneDrive content retrieval

[Standalone query](../correlations/MG63.kql) · [Detection](../README.md#mg63)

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
let Hits = materialize(
GraphHits
| join kind=leftouter Evidence on AadTenantId,RequestId
| extend HasWorkloadEvidence=isnotnull(LatestWorkTime)
| summarize Requests=dcount(RequestId), MatchedGraphRequests=dcountif(RequestId,HasWorkloadEvidence), arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId,Bucket=bin(TimeGenerated,1h)
| where Requests>=100
);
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

## MG64 — High file API response volume

[Standalone query](../correlations/MG64.kql) · [Detection](../README.md#mg64)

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
let Hits = materialize(
GraphHits
| join kind=leftouter Evidence on AadTenantId,RequestId
| extend HasWorkloadEvidence=isnotnull(LatestWorkTime)
| summarize ResponseBytes=sum(ResponseSizeBytes), MatchedGraphRequests=dcountif(RequestId,HasWorkloadEvidence), arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId,Bucket=bin(TimeGenerated,1h)
| where ResponseBytes>=52428800
);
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

## MG65 — Unfamiliar app accesses sensitivity-labelled files

[Standalone query](../correlations/MG65.kql) · [Detection](../README.md#mg65)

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
let Hits = materialize(
Success
| where RequestMethod =~ "GET" and IsFiles
| join kind=leftanti KnownFileApps on AadTenantId, ActorKey, AppId
| where isnotempty(SignInActivityId)
| join kind=inner Relevant on $left.SignInActivityId == $right.WorkToken
| where (isempty(WorkTenant) or isempty(AadTenantId) or WorkTenant =~ AadTenantId) and abs(datetime_diff("minute", TimeGenerated, WorkTime)) <= 60
| summarize arg_max(WorkTime, *) by RequestId
);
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

## MG66 — External sharing permission changes

[Standalone query](../correlations/MG66.kql) · [Detection](../README.md#mg66)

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
let Hits = materialize(
Success
| where IsWrite and IsFiles and (Path contains "/invite" or Path contains "/permissions" or Path contains "/createlink")
| where isnotempty(SignInActivityId)
| join kind=inner Relevant on $left.SignInActivityId == $right.WorkToken
| where (isempty(WorkTenant) or isempty(AadTenantId) or WorkTenant =~ AadTenantId) and abs(datetime_diff("minute", TimeGenerated, WorkTime)) <= 60
| summarize arg_max(WorkTime, *) by RequestId
);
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

## MG67 — Anonymous sharing link created

[Standalone query](../correlations/MG67.kql) · [Detection](../README.md#mg67)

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
let Hits = materialize(
Success
| where RequestMethod =~ "POST" and IsFiles and Path contains "/createlink"
| where isnotempty(SignInActivityId)
| join kind=inner Relevant on $left.SignInActivityId == $right.WorkToken
| where (isempty(WorkTenant) or isempty(AadTenantId) or WorkTenant =~ AadTenantId) and abs(datetime_diff("minute", TimeGenerated, WorkTime)) <= 60
| summarize arg_max(WorkTime, *) by RequestId
);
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

## MG68 — Mass file deletion or modification

[Standalone query](../correlations/MG68.kql) · [Detection](../README.md#mg68)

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
let Hits = materialize(
GraphHits
| join kind=leftouter Evidence on AadTenantId,RequestId
| extend HasWorkloadEvidence=isnotnull(LatestWorkTime)
| summarize Requests=dcount(RequestId), MatchedGraphRequests=dcountif(RequestId,HasWorkloadEvidence), arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId,Bucket=bin(TimeGenerated,1h)
| where Requests>=50
);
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

## MG69 — Cross-site collection

[Standalone query](../correlations/MG69.kql) · [Detection](../README.md#mg69)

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
let Hits = materialize(
Success
| where RequestMethod =~ "GET" and IsFiles
| where isnotempty(SignInActivityId)
| join kind=inner Relevant on $left.SignInActivityId == $right.WorkToken
| where (isempty(WorkTenant) or isempty(AadTenantId) or WorkTenant =~ AadTenantId) and abs(datetime_diff("minute", TimeGenerated, WorkTime)) <= 60
| summarize SiteCount=dcountif(WorkSite,isnotempty(WorkSite)), WorkOperations=make_set(Operation,20), Sites=make_set(WorkSite,50), arg_max(TimeGenerated, *) by AadTenantId, ActorKey, AppId, Bucket=bin(TimeGenerated, 1h)
| where SiteCount >= 10
);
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

## MG70 — Teams chat or channel message collection

[Standalone query](../correlations/MG70.kql) · [Detection](../README.md#mg70)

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
let Hits = materialize(
GraphHits
| join kind=leftouter Evidence on AadTenantId,RequestId
| extend HasWorkloadEvidence=isnotnull(LatestWorkTime)
| summarize Requests=dcount(RequestId), MatchedGraphRequests=dcountif(RequestId,HasWorkloadEvidence), arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId,Bucket=bin(TimeGenerated,1h)
| where Requests>=50
);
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

## MG71 — Mass Teams message posting

[Standalone query](../correlations/MG71.kql) · [Detection](../README.md#mg71)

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
let Hits = materialize(
GraphHits
| join kind=leftouter Evidence on AadTenantId,RequestId
| extend HasWorkloadEvidence=isnotnull(LatestWorkTime)
| summarize Requests=dcount(RequestId), MatchedGraphRequests=dcountif(RequestId,HasWorkloadEvidence), arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId,Bucket=bin(TimeGenerated,1h)
| where Requests>=30
);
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

## MG72 — Unexpected Teams membership or app installation changes

[Standalone query](../correlations/MG72.kql) · [Detection](../README.md#mg72)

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
let Hits = materialize(
GraphHits
| join kind=leftouter Evidence on AadTenantId,RequestId
| extend HasWorkloadEvidence=isnotnull(LatestWorkTime)
);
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

## MG73 — Conditional Access policy weakened or changed

[Standalone query](../correlations/MG73.kql) · [Detection](../README.md#mg73)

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
let Hits = materialize(
Success
| where IsWrite and Path startswith "/identity/conditionalaccess"
| extend GraphActor=tolower(coalesce(UserId,ServicePrincipalId,AppId))
| join kind=inner Relevant on $left.GraphActor == $right.AuditActor
| where abs(datetime_diff("minute", TimeGenerated, AuditTime)) <= 30
| summarize arg_min(AuditTime, *) by RequestId
);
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

## MG74 — Unusual security alert or incident status modification

[Standalone query](../correlations/MG74.kql) · [Detection](../README.md#mg74)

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
let Hits = materialize(
Success
| where RequestMethod =~ "PATCH" and Family=="security" and Path matches regex @"^/security/(incidents|alerts|alerts_v2)/[^/]+"
| join kind=leftanti Known on AadTenantId,ActorKey,AppId
| extend SecurityObject=extract(@"(?i)/security/(?:incidents|alerts|alerts_v2)/([^/?]+)",1,RequestUri)
| join kind=leftouter Alerts on $left.SecurityObject == $right.DefAlertId
);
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

## MG75 — Authentication policy weakened or modified

[Standalone query](../correlations/MG75.kql) · [Detection](../README.md#mg75)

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
let Hits = materialize(
Success
| where IsWrite and (Path startswith "/policies/authenticationmethodspolicy" or Path startswith "/policies/identitysecuritydefaultsenforcementpolicy" or Path startswith "/policies/authorizationpolicy")
| extend GraphActor=tolower(coalesce(UserId,ServicePrincipalId,AppId))
| join kind=inner Relevant on $left.GraphActor == $right.AuditActor
| where abs(datetime_diff("minute", TimeGenerated, AuditTime)) <= 30
| summarize arg_min(AuditTime, *) by RequestId
);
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

## MG76 — Mass directory object deletion

[Standalone query](../correlations/MG76.kql) · [Detection](../README.md#mg76)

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
let Hits = materialize(
Success
| where RequestMethod =~ "DELETE" and Family in ("users","groups","applications","serviceprincipals") and Path matches regex @"^/[^/]+/[^/]+/?$"
| extend GraphActor=tolower(coalesce(UserId,ServicePrincipalId,AppId))
| join kind=inner Relevant on $left.GraphActor == $right.AuditActor
| where abs(datetime_diff("minute", TimeGenerated, AuditTime)) <= 30
| summarize arg_min(AuditTime, *) by RequestId
| summarize DeletedPaths=dcount(Path), Paths=make_set(Path,100),arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId,Bucket=bin(TimeGenerated,30m)
| where DeletedPaths>=10
);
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

## MG77 — Unexpected Intune security policy modification

[Standalone query](../correlations/MG77.kql) · [Detection](../README.md#mg77)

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
let Hits = materialize(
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
);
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

## MG78 — Unexpected remote device management action

[Standalone query](../correlations/MG78.kql) · [Detection](../README.md#mg78)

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
let Hits = materialize(
Success
| where RequestMethod =~ "POST" and Path matches regex @"^/devicemanagement/manageddevices/[^/]+/(wipe|retire|rebootnow|remotelock|resetpasscode|syncdevice|cleanwindowsdevice)(/|$)"
| extend TargetDevice=extract(@"^/devicemanagement/manageddevices/([^/]+)",1,Path)
| join kind=inner Intune on $left.TargetDevice==$right.AuditDevice
| where abs(datetime_diff("minute",TimeGenerated,IntuneTime))<=30
| summarize arg_max(IntuneTime,*) by RequestId
);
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

## MG79 — Graph privileged changes followed by Azure control-plane writes

[Standalone query](../correlations/MG79.kql) · [Detection](../README.md#mg79)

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
let Hits = materialize(
Success
| where IsWrite and (Path contains "/approleassignments" or Path contains "/addpassword" or Path contains "/addkey" or Path contains "/rolemanagement/directory" or Path contains "/federatedidentitycredentials")
| extend GraphActor=tolower(ActorKey)
| join kind=inner AzureWrites on $left.GraphActor == $right.AzureActor
| where AzureTime between (TimeGenerated .. TimeGenerated + 2h)
| summarize arg_min(AzureTime,*) by RequestId
);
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

## MG80 — Graph access from a threat-intelligence IP

[Standalone query](../correlations/MG80.kql) · [Detection](../README.md#mg80)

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
let Hits = materialize(
Success
| where isnotempty(IPAddress)
| join kind=inner Indicators on $left.NormalizedIP == $right.TIKey
| summarize arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId,IPAddress,IndicatorId
);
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

## MG81 — Authorization failures followed by successful API access

[Standalone query](../correlations/MG81.kql) · [Detection](../README.md#mg81)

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
let Hits = materialize(
Success
| where isnotempty(IPAddress)
| extend CandidateBucket=bin(TimeGenerated,30m)
| join kind=inner Failures on AadTenantId,ActorKey,AppId,NormalizedIP,Family,CandidateBucket
| where FailureTime between (TimeGenerated-30m .. TimeGenerated) and FailureTime < TimeGenerated
| summarize Failures=dcount(FailureId), LastFailure=max(FailureTime), arg_max(TimeGenerated,*) by AadTenantId,RequestId
| where Failures>=10
);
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

## MG82 — Abnormal Graph batch API usage

[Standalone query](../correlations/MG82.kql) · [Detection](../README.md#mg82)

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
let Hits = materialize(
Batches
| summarize BatchCount=dcount(OperationId),TotalSubrequests=sum(Subrequests),arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId,Bucket
| where BatchCount>=10 or TotalSubrequests>=100
);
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

## MG83 — Graph API request or response volume spike

[Standalone query](../correlations/MG83.kql) · [Detection](../README.md#mg83)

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
let Hits = materialize(
Success
| summarize Requests=dcount(RequestId),ResponseBytes=sum(ResponseSizeBytes),arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId
| join kind=inner Hist on AadTenantId,ActorKey,AppId
| where (Requests>=200 and Requests>=5*AvgN) or (ResponseBytes>=10485760 and ResponseBytes>=5*AvgBytes)
);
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

## MG84 — AI application uses a privileged Graph endpoint

[Standalone query](../correlations/MG84.kql) · [Detection](../README.md#mg84)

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
let Hits = materialize(
Success
| where (strcat(Roles," ",Scopes) matches regex @"(?i)(^|[^a-z0-9.])(RoleManagement\.ReadWrite\.Directory|Directory\.ReadWrite\.All|AppRoleAssignment\.ReadWrite\.All|Application\.ReadWrite\.All|Policy\.ReadWrite\.ConditionalAccess|Policy\.ReadWrite\.AuthenticationMethod|UserAuthenticationMethod\.ReadWrite\.All|Mail\.ReadWrite|Mail\.Read|Mail\.Send|Files\.ReadWrite\.All|Files\.Read\.All|Sites\.FullControl\.All|Sites\.ReadWrite\.All|Chat\.Read\.All|ChannelMessage\.Read\.All|Group\.ReadWrite\.All)([^a-z0-9.]|$)")
| where (IsSensitive or Family in ("applications","serviceprincipals","rolemanagement","identity","policies","security","devicemanagement"))
| extend AIKey=tolower(AppId)
| join kind=inner AIApps on $left.AIKey == $right.WatchKey
| summarize Requests=dcount(RequestId),Writes=countif(IsWrite),arg_max(TimeGenerated,*) by AadTenantId,ActorKey,AppId,Bucket=bin(TimeGenerated,30m)
| where Writes>0 or Requests>=50
);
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

## MG85 — Graph throttling or repeated access failures

[Standalone query](../correlations/MG85.kql) · [Detection](../README.md#mg85)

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
let Hits = materialize(
Recent
| summarize Total=dcount(RequestId),Throttles=countif(ResponseStatusCode==429),
    Errors=countif(ResponseStatusCode in (401,403) or ResponseStatusCode>=500),arg_max(TimeGenerated,*)
 by AadTenantId,ActorKey,AppId,Bucket=bin(TimeGenerated,30m)
| where Throttles>=30 or Errors>=50
| extend FailureRate=todouble(Throttles+Errors)/max_of(1.0,todouble(Total))
);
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

