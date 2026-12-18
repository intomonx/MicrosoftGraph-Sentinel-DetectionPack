"""Additional v2.0 offline tests (not KQL or ARM provider execution)."""
import json,re,unittest,uuid
from pathlib import Path
from export_pack import manifest,repeat_group_template
from tenant_guard import check_result

P=Path(__file__).resolve().parent
M=manifest()
T='aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'
class Operations(unittest.TestCase):
    def test_no_legacy_guid_change(self):
        for r in M[:85]:
            self.assertEqual(r['guid'],str(uuid.uuid5(uuid.NAMESPACE_URL,'https://example.invalid/microsoft-graph-detection-pack/v1/'+r['id'])))
    def test_tenant_guard(self):
        row={'Events':12,'KnownTenantIds':[T],'MissingTenant':0}
        self.assertEqual(check_result([row],T),T)
        for bad in ([],[dict(row,Events=0)],[dict(row,KnownTenantIds=[T,'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb'])],[dict(row,MissingTenant=1)],[dict(row,KnownTenantIds=[])],{'partialError':{'message':'partial'}}):
            with self.assertRaises(ValueError):check_result(bad,T)
    def test_repeat_group_export(self):
        bulk=repeat_group_template(M)
        self.assertEqual(len(bulk['resources']),100)
        self.assertFalse(bulk['parameters']['enabled']['defaultValue'])
        for r,resource in zip(M,bulk['resources']):
            p=resource['properties']
            self.assertIn('hash_sha256',p['query'])
            self.assertIn(r['id'],p['query'])
            self.assertEqual(p['eventGroupingSettings']['aggregationKind'],'AlertPerResult')
            self.assertEqual(p['incidentConfiguration']['groupingConfiguration']['groupByCustomDetails'],['GraphRepeatKey'])
            self.assertEqual(p['customDetails']['GraphRepeatKey'],'GraphRepeatKey')
            self.assertIn('where isnotempty(AadTenantId) and isnotempty(RequestId)',p['query'])
    def test_new_predicates(self):
        q=lambda n:(P/f'queries/MG{n}.kql').read_text()
        self.assertIn('crosstenantaccesspolicy',q(86))
        self.assertIn('set_difference',q(88))
        self.assertIn('updateallowedcombinations',q(89))
        self.assertIn('set_difference',q(89))
        self.assertIn('MGApprovedSubscriptionApps',q(91))
        self.assertIn('reauthorize',q(92))
        self.assertIn('MGEmergencyAccounts',q(94))
        self.assertIn('parse_ipv4_mask',q(95))
        self.assertIn('AADServicePrincipalRiskEvents',q(95))
        self.assertIn('AADProvisioningLogs',q(97))
        self.assertIn('MGAgentIdentities',q(98))
        self.assertIn('e8c77dc2-69b3-43f4-bc51-3213c9d915b4',q(99))
        self.assertIn('WriteTime < TimeGenerated',q(100))
        self.assertIn('AADUserRiskEvents',q(100))
    def test_workbook_playbook_templates(self):
        w=json.loads((P/'workbook/azuredeploy.json').read_text())
        nb=json.loads(w['variables']['notebookJson'])
        self.assertEqual(nb['version'],'Notebook/1.0')
        self.assertEqual(len(nb['items']),6)
        p=json.loads((P/'playbook/azuredeploy.json').read_text())
        res=p['resources'][0]
        self.assertEqual(res['properties']['state'],'Disabled')
        self.assertFalse(p['parameters']['writeComment']['defaultValue'])
        self.assertEqual(res['identity']['type'],'SystemAssigned')
        self.assertIn('base64(last(split',json.dumps(res))
        self.assertNotIn('roleAssignments',json.dumps(p))
        self.assertEqual(len(p['resources']),1)
    def test_operations_inventory(self):
        files=list((P/'operations').glob('*.kql'))
        self.assertEqual(len(files),13)
        health=json.loads((P/'operations/health-template.json').read_text())
        self.assertFalse(health['parameters']['enabled']['defaultValue'])
        self.assertFalse(health['resources'][0]['properties']['incidentConfiguration']['createIncident'])
        from validate import balanced
        for file in files:balanced(file.read_text())
        balanced((P/'playbook/incident-enrichment.kql').read_text())
    def test_coverage_matrix(self):
        s=(P/'docs/COVERAGE.md').read_text()
        self.assertEqual(len(re.findall(r'^\| MG\d{2,3} \|',s,re.M)),100)

if __name__=='__main__':unittest.main(verbosity=2)
