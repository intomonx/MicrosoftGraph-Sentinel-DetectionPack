"""Regression checks for generated KQL, investigation links and portable exports."""
import json
from pathlib import Path
import re
import unittest
from export_pack import manifest, catalog, without_office, OPTIONAL_OFFICE
from validate import balanced

ROOT = Path(__file__).resolve().parent
RULES = manifest()

def query(n):
    return (ROOT / RULES[n-1]['detection']).read_text()

def predicates(n):
    hit = next(x for x in query(n).splitlines() if 'let GraphHits =' in x)
    return [re.compile(pattern) for pattern in re.findall(r'Path matches regex @"([^"]+)"', hit)]

class Coverage(unittest.TestCase):
    def test_links_and_portable_queries(self):
        matrix = (ROOT / 'docs/COVERAGE.md').read_text()
        portable = catalog(RULES)
        fence = chr(96)*3
        blocks = re.findall(fence+r'kusto\n(.*?)\n'+fence,portable,re.S)
        self.assertEqual(len(blocks),230)
        for i,r in enumerate(RULES):
            row = next(line for line in matrix.splitlines() if line.startswith('| '+r['id']+' |'))
            self.assertIn('../README.md#'+r['id'].lower()+')',row)
            for key in ('detection','correlation','template'):
                self.assertIn('(../'+r[key]+')', row)
            for j,key in enumerate(('detection','correlation')):
                self.assertEqual(blocks[2*i+j],(ROOT/r[key]).read_text().rstrip(),r['id'])
        self.assertEqual(blocks[-1],(ROOT/'checks/routes.kql').read_text().rstrip())
        for folder in ('pivots','operations'):
            readme = (ROOT/folder/'README.md').read_text()
            for path in (ROOT/folder).glob('*.kql'):
                self.assertIn('('+path.name+')',readme)
                self.assertIn(path.read_text().rstrip(),blocks)
    def test_missing_office_table(self):
        self.assertEqual(len(OPTIONAL_OFFICE),15)
        required=set()
        for r in RULES:
            if r['id'] not in OPTIONAL_OFFICE:
                with self.assertRaises(ValueError):
                    without_office(r)
                if 'OfficeActivity' in r['sources']:required.add(r['id'])
                continue
            variant=without_office(r)
            self.assertNotIn('OfficeActivity',variant)
            self.assertIn('MicrosoftGraphActivityLogs',variant)
            self.assertEqual('AuditLogs' in variant,r['id']=='MG58')
            balanced(variant)
        self.assertEqual(required,{'MG56','MG61','MG65','MG66','MG67','MG69'})
    def test_route_expressions(self):
        # Use the actual route patterns in the generated KQL. Python regex is a
        # fixture model. checks/routes.kql separately runs the real Kusto path logic.
        for n,yes,no in [
          (63,['/drives/a/items/b/content','/me/drive/root:/a/b:/content','/shares/a/driveitem/content'],
              ['/sites/a/permissions','/me/messages/b/content','/drives/a/items/b/content/permissions']),
          (68,['/me/drive/root:/a/b:/content','/drives/a/items/b'],['/drives/a/items/b/permissions/c']),
          (70,['/teams/a/channels/getAllMessages','/users/b/chats/getAllMessages','/chats/a/messages/delta'],
              ['/teams/a/channels/b/messagesExtra']),
          (71,['/teams/a/channels/b/messages/c/replies','/chats/a/messages'],
              ['/chats/a/messages/b/setReaction','/teams/a/channels/b/messages/c/softDelete']),
          (72,['/me/teamwork/installedApps','/users/a/teamwork/installedApps/b','/teams/a/members/c'],
              ['/groups/a/members/c','/teams/a/membershipRequests']),
          (59,['/me/messages/a','/users/x/messages/y/permanentDelete','/me/messages/b/move'],
              ['/me/messages/b/attachments/c','/me/mailFolders/a/move'])]:
            patterns=predicates(n)
            for path in yes+no:
                self.assertEqual(any(p.search(path.lower()) for p in patterns),path in yes,(n,path))
        for n in range(1,101):
            self.assertIn('RawPath=strcat("/",trim_start(',query(n))
            self.assertNotIn('parse_url(RequestUri).Path',query(n))
        for n in (63,65,69):
            self.assertIn('ResponseStatusCode == 302 and Path matches regex',query(n))
        self.assertEqual(query(65).count('ResponseStatusCode == 302'),2)
        self.assertNotIn('ResponseStatusCode == 302',query(64))
    def test_temporal_and_target_guards(self):
        for n in (11,13,14,15,16,17,18,44,48,58):
            self.assertEqual(RULES[n-1]['period'],'P2D')
            self.assertIn('ago(27h)',query(n))
        self.assertNotIn('Action has "revoke"',query(11))
        self.assertIn('Update StsRefreshTokenValidFrom Timestamp',query(11))
        for n in (45,46,47):
            self.assertIn('GraphUserTarget == TargetId or GraphUserTarget == TargetUPN',query(n))
        self.assertIn('"registered"',query(46))
        self.assertIn('"deleted"',query(47))
        for n in (16,17):
            self.assertLess(query(n).index('mv-expand Entry='),query(n).index('EntryText contains'))
            self.assertIn('KeyIdentifier',query(n))
            self.assertIn('isnotnull(toguid(CredKey))',query(n))
        self.assertIn('DeletedTarget == TargetId',query(76))
    def test_operational_embeds(self):
        health = (ROOT/'operations/01-log-health.kql').read_text()
        self.assertIn('LastEvent)\n| extend Health=',health)
        template=json.loads((ROOT/'operations/health-template.json').read_text())
        self.assertTrue(template['resources'][0]['properties']['query'].startswith(health))
        workbook=json.loads((ROOT/'workbook/azuredeploy.json').read_text())
        items=json.loads(workbook['variables']['notebookJson'])['items']
        for item in items:
            if item['type']==3:
                self.assertEqual(item['content']['query'],(ROOT/'operations'/item['name']).read_text())
        playbook=json.loads((ROOT/'playbook/azuredeploy.json').read_text())
        self.assertEqual(playbook['variables']['queryTemplate'],(ROOT/'playbook/incident-enrichment.kql').read_text())
        self.assertIn('partialError',json.dumps(playbook))
        self.assertFalse(playbook['parameters']['writeComment']['defaultValue'])

if __name__=='__main__':
    unittest.main(verbosity=2)
