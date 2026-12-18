"""Static schema contracts and synthetic semantic regression tests; not KQL execution."""
import csv, io, ipaddress, json, re, unittest
from export_pack import export_csv, aggregate_template
from pathlib import Path
from urllib.parse import urlsplit
from review_rules import PERM_REGEX, HIGH_PERMS
P=Path(__file__).resolve().parent
M={x['id']:x for x in json.loads((P/'manifest.json').read_text())}
S=json.loads((P/'schema-snapshot.json').read_text())['tables']
# Fields directly referenced in source-specific query blocks. Dynamic nested
# properties are separately documented and tested only as hypothetical fixtures.
REQUIRED={
'microsoftgraphactivitylogs':'TimeGenerated AadTenantId RequestId RequestUri UserId AppId ServicePrincipalId IPAddress ClientAuthMethod DeviceId Location OperationId RequestMethod ResponseSizeBytes ResponseStatusCode Roles Scopes SessionId SignInActivityId TokenIssuedAt UserAgent ConditionalAccessStatus Wids UniqueTokenId IdentityProvider ClientRequestId ApiVersion DurationMs',
'signinlogs':'TimeGenerated CreatedDateTime ResultType RiskLevelDuringSignIn UniqueTokenIdentifier UserPrincipalName IPAddress CorrelationId UserId AppId SessionId ConditionalAccessStatus UserAgent Type',
'aadnoninteractiveusersigninlogs':'TimeGenerated CreatedDateTime ResultType RiskLevelDuringSignIn UniqueTokenIdentifier UserPrincipalName IPAddress CorrelationId UserId AppId SessionId ConditionalAccessStatus UserAgent Type',
'aadserviceprincipalsigninlogs':'TimeGenerated CreatedDateTime UniqueTokenIdentifier ResultType IPAddress AppId ServicePrincipalCredentialKeyId ServicePrincipalName ServicePrincipalId CorrelationId SessionId UserAgent Type',
'aadmanagedidentitysigninlogs':'TimeGenerated UniqueTokenIdentifier ResultType AppId ServicePrincipalId',
'adfssigninlogs':'TimeGenerated UniqueTokenIdentifier IPAddress AppId UserAgent Type',
'auditlogs':'TimeGenerated ActivityDateTime Result ResultType TargetResources InitiatedBy Id OperationName AADTenantId CorrelationId',
'aadriskyusers':'TimeGenerated RiskLastUpdatedDateTime Id IsDeleted RiskState RiskLevel',
'aadriskyserviceprincipals':'TimeGenerated RiskLastUpdatedDateTime Id RiskState RiskLevel DisplayName',
'officeactivity':'TimeGenerated AppAccessContext ResultStatus Operation OfficeWorkload UserId OfficeObjectId Parameters OperationProperties ModifiedProperties MailboxOwnerUPN OfficeId OrganizationId TargetUserOrGroupType TargetUserOrGroupName SensitivityLabelId Site_ Site_Url',
'identityinfo':'TimeGenerated AccountObjectId AccountUPN AssignedRoles BlastRadius',
'deviceinfo':'TimeGenerated AadDeviceId DeviceId DeviceName OnboardingStatus',
'urlclickevents':'TimeGenerated ThreatTypes ActionType IsClickedThrough AccountUpn Url NetworkMessageId',
'emailevents':'TimeGenerated EmailDirection SenderFromAddress NetworkMessageId',
'alertinfo':'TimeGenerated Title AlertId Severity',
'alertevidence':'TimeGenerated AccountObjectId EvidenceRole AlertId',
'intuneauditlogs':'TimeGenerated OperationName Identity Properties ResultType',
'azureactivity':'TimeGenerated ActivityStatusValue OperationNameValue Claims_d _ResourceId Caller',
'threatintelindicators':'TimeGenerated Id IsActive Revoked IsDeleted ValidFrom ValidUntil ObservableKey ObservableValue Tags',
'aadprovisioninglogs':'TimeGenerated AADTenantId ServicePrincipal Id JobId ProvisioningAction ResultType',
'aaduserriskevents':'TimeGenerated Id LastUpdatedDateTime UserId ActivityDateTime DetectedDateTime RiskEventType RiskLevel RiskState',
'aadserviceprincipalriskevents':'TimeGenerated Id LastUpdatedDateTime ServicePrincipalId AppId ActivityDateTime DetectedDateTime RiskEventType RiskLevel RiskState',
'cloudappevents':'TimeGenerated OAuthAppId AccountObjectId ActionType Application IsAdminOperation IsAnonymousProxy IsExternalUser ReportId',
'behavioranalytics':'TimeGenerated UserPrincipalName InvestigationPriority ActivityType ActionType SourceRecordId',
'devicenetworkevents':'TimeGenerated DeviceId RemoteUrl RemoteIP InitiatingProcessUniqueId InitiatingProcessAccountObjectId',
'deviceprocessevents':'TimeGenerated DeviceId ProcessUniqueId FileName ProcessCreationTime',
'securityalert':'TimeGenerated SystemAlertId Entities StartTime AlertSeverity AlertName ProductName',
'securityincident':'TimeGenerated IncidentName AlertIds',

}
def Q(n):return (P/M[f'MG{n:02}']['detection']).read_text()
def C(n):return (P/M[f'MG{n:02}']['correlation']).read_text()
def path_class(uri):
    # Python model of KQL route classifier, not an execution of KQL.
    path=re.sub(r'^/(v1\.0|beta)(/|$)','/',urlsplit(uri).path,flags=re.I).lower()
    mail=bool(re.search(r'^/(me|users/[^/]+)/(mailfolders|messages|mailboxsettings|sendmail)(/|$)',path))
    files=bool(re.search(r'^/(drives?|sites)(/|$)|^/shares/[^/]+/driveitem(/|$)|^/(me|users/[^/]+|groups/[^/]+)/(drives?)(/|$)',path))
    teams=bool(re.search(r'^/(teams|chats|teamwork)(/|$)|^/(me|users/[^/]+)/(chats|joinedteams|teamwork)(/|$)',path))
    return (mail,files,teams)
class Review(unittest.TestCase):
    def test_all_28_table_contracts(self):
        self.assertEqual(set(REQUIRED),set(S))
        for table,names in REQUIRED.items():
            with self.subTest(table=table):
                self.assertTrue(set(names.split())<=set(S[table]['columns']),set(names.split())-set(S[table]['columns']))
    def test_all_100_contracts(self):
        for n in range(1,101):
            with self.subTest(rule=n):
                r=M[f'MG{n:02}'];q=Q(n);c=C(n)
                self.assertIn('summarize arg_max(TimeGenerated, *) by AadTenantId, RequestId',q)
                self.assertIn('where isnotempty(RequestId)',q)
                self.assertIn('ActorKey=tolower(coalesce(UserId,ServicePrincipalId,AppId))',q)
                self.assertIn('on $left.SignInActivityId == $right.CtxToken',c)
                self.assertNotIn('tolower(SignInActivityId)',q+c)
                self.assertIn('join kind=leftouter CorrelationAuth',c)
                self.assertNotIn('OAuthAppInfo\n',q)
                self.assertLess(len(q),10000,'Keep analytic KQL below 10k characters, verify provider limit in tenant')
                self.assertIn(r['id'],r['template'])
                template=json.loads((P/r['template']).read_text())
                prop=template['resources'][0]['properties']
                self.assertEqual(prop['query'],q)
                self.assertFalse(template['parameters']['enabled']['defaultValue'])
                self.assertEqual(prop['incidentConfiguration']['groupingConfiguration']['enabled'],False)
                # KQL explicit lookbacks must not exceed deployment queryPeriod.
                # G() and ago() literal windows are inspected; dynamic function spans excluded.
                periods={'PT3H':180,'P1D':1440,'P2D':2880,'P7D':10080,'P14D':20160}
                unit={'m':1,'h':60,'d':1440}
                lookbacks=[int(x)*unit[y] for x,y in re.findall(r'\b(?:ago|G)\(\s*(\d+)([mhd])\s*\)',q)]
                self.assertTrue(all(x<=periods[r['period']] for x in lookbacks),(r['id'],lookbacks,r['period']))
    def test_workload_paths(self):
        cases={
        'https://graph.microsoft.com/v1.0/me/messages?$top=2':(True,False,False),
        '/beta/users/abc/mailFolders/inbox/messageRules':(True,False,False),
        '/v1.0/teams/a/channels/b/messages':(False,False,True),
        '/v1.0/chats/a/messages':(False,False,True),
        '/v1.0/users/a/chats/b/messages':(False,False,True),
        '/v1.0/groups/a/drive/items/b':(False,True,False),
        '/beta/sites/a/drives/b/items/c':(False,True,False),
        '/v1.0/users/a/drive/root':(False,True,False),
        '/v1.0/users/a/memberOf':(False,False,False),
        '/v1.0/servicePrincipals/a/appRoleAssignments':(False,False,False)}
        for uri,expected in cases.items():
            self.assertEqual(path_class(uri),expected,uri)
    def test_permission_token_boundaries(self):
        for x in HIGH_PERMS:self.assertIsNotNone(re.search(PERM_REGEX,f'["{x}"]'))
        for x in ['NotMail.Read','Mail.Read.Other','User.Read','Sites.Read.AllFake']:
            self.assertIsNone(re.search(PERM_REGEX,x),x)
    def test_specific_regressions(self):
        for n in (13,15,42,58):
            q=Q(n)
            self.assertIn('ServicePrincipal.ObjectID',q)
            self.assertIn('GrantClientId',q)
        self.assertIn('TokenIssuedAt < AuditTime',Q(11))
        self.assertIn('TokenIssuedAt >= AuditTime',Q(48))
        self.assertIn('AuditTime <= TimeGenerated',Q(11))
        self.assertIn('WorkTargetType in~ ("Guest","Partner")',Q(66))
        self.assertIn('_GetWatchlist("MGPublisherRiskApps")',Q(25))
        self.assertNotIn('OAuthAppInfo',Q(25))
        self.assertIn('FailureTime < TimeGenerated',Q(81))
        self.assertIn('mv-expand AuditDeviceId',Q(78))
        self.assertNotIn('coalesce(IsDeleted,false)',Q(21))
        for n in (51,52,53,54,55,59,60,62,63,64,68,70,71,72):
            self.assertIn('join kind=leftouter Evidence',Q(n))
            self.assertIn('HasWorkloadEvidence',Q(n))
        self.assertLess((P/'README.md').stat().st_size,500*1024)
        self.assertLess((P/'docs'/'CORRELATION-CATALOG.md').stat().st_size,1024)
    def test_manifest_and_guid_consistency(self):
        buffer=io.StringIO(newline='')
        export_csv(list(M.values()), buffer)
        buffer.seek(0)
        rows=list(csv.DictReader(buffer))
        bulk=aggregate_template(list(M.values()))
        self.assertEqual(len(bulk['resources']),100)
        self.assertEqual(len({r['name'] for r in bulk['resources']}),100)
        self.assertEqual(len(rows),100)
        self.assertEqual({x['id'] for x in rows},set(M))
        self.assertEqual(len({m['guid'] for m in M.values()}),100)
        for r in M.values():
            for key in ('detection','correlation','template'):
                self.assertTrue((P/r[key]).is_file())
            self.assertTrue(set(x.lower() for x in r['sources'] if not x.startswith('Watchlist:'))<=set(S))
if __name__=='__main__':unittest.main(verbosity=2)
