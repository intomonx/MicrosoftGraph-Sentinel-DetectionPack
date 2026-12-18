#!/usr/bin/env python3
"""Generate bulk exports on demand from the maintained individual templates and manifest."""
import argparse
import csv
import copy
import json
from pathlib import Path

P = Path(__file__).resolve().parent
FIELDS = ['id','title','category','severity','sources','confidence','period','freq',
          'tactics','techniques','watchlist','guid','template','detection','correlation',
          'logic','tune','triage']

def manifest():
    return json.loads((P / 'manifest.json').read_text(encoding='utf-8'))

def aggregate_template(rules):
    """Build the bulk ARM export from the canonical individual templates."""
    result = None
    seen = set()
    for rule in rules:
        document = json.loads((P / rule['template']).read_text(encoding='utf-8'))
        if len(document['resources']) != 1:
            raise ValueError(f"Expected one resource for {rule['id']}")
        resource = document['resources'][0]
        if resource['name'] in seen:
            raise ValueError(f"Duplicate ARM resource: {rule['id']}")
        seen.add(resource['name'])
        header = {k: v for k, v in document.items() if k != 'resources'}
        if result is None:
            result = {**header, 'resources': []}
        elif {k: v for k, v in result.items() if k != 'resources'} != header:
            raise ValueError(f"Template header mismatch: {rule['id']}")
        if header['parameters']['enabled']['defaultValue'] is not False:
            raise ValueError(f"Unsafe enabled default: {rule['id']}")
        result['resources'].append(resource)
    if result is None:
        raise ValueError('No rules to export')
    return result

def repeat_group_template(rules):
    """Opt-in repeat-incident grouping, not suppression. Representative key can change."""
    bulk=copy.deepcopy(aggregate_template(rules))
    for rule, resource in zip(rules,bulk['resources']):
        prop=resource['properties']
        rid=rule['id']
        # Use same rule/tenant/request identity only, never merge all actors.
        prop['query']=prop['query'].rstrip()+f'\n| where isnotempty(AadTenantId) and isnotempty(RequestId)\n| extend GraphRepeatKey=hash_sha256(strcat("{rid}","|",tolower(AadTenantId),"|",RequestId))\n| summarize arg_max(TimeGenerated,*) by GraphRepeatKey\n'
        prop['customDetails']['GraphRepeatKey']='GraphRepeatKey'
        prop['eventGroupingSettings']={'aggregationKind':'AlertPerResult'}
        prop['incidentConfiguration']['groupingConfiguration'].update(
            enabled=True,matchingMethod='Selected',groupByCustomDetails=['GraphRepeatKey'],
            groupByEntities=[],groupByAlertDetails=[],lookbackDuration='PT3H',reopenClosedIncident=False)
    return bulk

def export_csv(rules, file):
    writer = csv.DictWriter(file, fieldnames=FIELDS, extrasaction='ignore')
    writer.writeheader()
    for rule in rules:
        writer.writerow({k: '; '.join(v) if isinstance(v,list) else v for k,v in rule.items()})

CATALOG = 'MicrosoftGraph-KQL-Catalog-v2.1.md'
SOURCE = 'https://github.com/intomonx/MicrosoftGraph-Sentinel-DetectionPack/blob/main/'
OPTIONAL_OFFICE = frozenset('MG51 MG52 MG53 MG54 MG55 MG58 MG59 MG60 MG62 MG63 MG64 MG68 MG70 MG71 MG72'.split())

def without_office(rule):
    """Standalone hunting version only where workload evidence is strictly optional."""
    if rule['id'] not in OPTIONAL_OFFICE:
        raise ValueError('Workload enrichment cannot be removed from '+rule['id'])
    q = (P / rule['detection']).read_text()
    head, tail = q.split('let WorkloadAudit = OfficeActivity', 1)
    if rule['id'] == 'MG58':
        prefix = 'let GrantAudit = AuditLogs'
        grant = tail.split(prefix,1)[1].split('let Sends=GrantHits',1)[0]
        result = head + prefix + grant + 'GrantHits\n'
    else:
        hit = tail.split('let GraphHits = materialize(',1)[1].split(');\nlet Evidence = GraphHits',1)[0]
        rest = tail.split('| extend HasWorkloadEvidence=isnotnull(LatestWorkTime)',1)[1]
        result = head + hit + rest.replace('MatchedGraphRequests=dcountif(RequestId,HasWorkloadEvidence), ', '')
    if any(word in result for word in ('OfficeActivity', 'WorkloadAudit','HasWorkloadEvidence','WorkToken')):
        raise ValueError('Unexpected workload dependency in '+rule['id'])
    return '// Hunting variant without workload enrichment. All remaining data sources are required.\n' + result

def catalog(rules):
    """Assemble a portable handbook from canonical rule files, without another tracked copy."""
    fence = chr(96)*3
    def kql(q):
        return f'{fence}kusto\n{q.rstrip()}\n{fence}'
    lines = ['# Microsoft Graph activity logs for Microsoft Sentinel', 
        '## KQL catalogue · Version 2.1.0',
        'Use one resource tenant per workspace. These 100 candidates are disabled by default. '
        'Validate fields, table access, watchlists, cost, time ranges and false positives before enabling any rule. '
        'Run one complete code block at a time. Do not concatenate the detection and correlation blocks.',
        'Each correlation includes its own detection and uses an exact case-sensitive token join to available Entra sign-in sources. '
        'Use at least seven days for correlation and the longer period shown for baseline rules. '
        'An unmatched row can indicate a missing token, retention gap or missing connector. '
        'For aggregated alerts, the sign-in describes the representative request only.',
        'An HTTP 302 on a drive content route records a redirect. Check the workload audit for completion. '
        'Repeated rows across scheduled runs remain possible. Query text and metadata can contain sensitive identifiers in results.',
        f'[Setup and deployment]({SOURCE}README.md) · [Residual gaps]({SOURCE}docs/COVERAGE.md) · '
        f'[Watchlist setup]({SOURCE}watchlists/) · [Operational queries](#operations) · [Native investigations](#investigations)',
        '## Rule index', '| ID | Use case | Severity | Required sources for the supplied detection |\n|---|---|---|---|']
    for r in rules:
        lines[-1] += f"\n| [{r['id']}](#{r['id'].lower()}) | {r['title']} | {r['severity']} | {', '.join(r['sources'])} |"
    for r in rules:
        rid=r['id']
        lines.extend([f'<a id="{rid.lower()}"></a>',f"## {rid} — {r['title']}",
            f"{r['category']} · {r['severity']} · {', '.join(r['techniques']) or 'Context dependent'} · [ARM template]({SOURCE}{r['template']})",
            r['logic'],f"**Data sources**  \n{', '.join(r['sources'])}",
            f"**Schedule**  \nRun every {r['freq']} with a {r['period']} query period. The recent Graph window is three hours unless the query specifies another window.",
            f"**Evidence**  \n{r['confidence']}",f"**Tuning**  \n{r['tune']}",f"**Investigation**  \n{r['triage']}"])
        if rid in OPTIONAL_OFFICE:
            lines.append('The supplied query references OfficeActivity even when there is no matching event. '
                         'If the entire table is unavailable, generate the hunting variant with '+chr(96)+'python3 export_pack.py --format without-office'+chr(96)+'.')
        lines += ['### Detection KQL',kql((P/r['detection']).read_text()),
                  '### Native correlation KQL',kql((P/r['correlation']).read_text()),'[Back to index](#rule-index)']
    lines.extend(['<a id="operations"></a>', '## Operations and hunting',
                  'Allow 91 days for the 90-day completed-day baseline. The other operations queries run in Sentinel. '
                  'The final workload-token pivot uses Defender XDR advanced hunting.'])
    for folder in ('operations','pivots'):
        for path in sorted((P/folder).glob('*.kql')):
            lines += ['### '+path.stem[3:].replace('-',' ').capitalize(), kql(path.read_text())]
    lines.extend(['<a id="investigations"></a>', '## Additional native investigations'])
    appendix=(P/'README.md').read_text().split('### B. Token and session',1)[1].split('\n## v2.',1)[0]
    lines += ['### B. Token and session'+appendix.strip('\n'), '## Synthetic regression test',
              'Run this in Logs. A successful test returns no rows. No tenant data is read.', kql((P/'checks/routes.kql').read_text())]
    return '\n\n'.join(lines)+'\n'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--format', choices=('all', 'arm', 'csv','repeat-group','markdown','without-office'), default='all')
    parser.add_argument('--output-dir', type=Path, default=P / 'exports')
    args = parser.parse_args()
    rules = manifest()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    if args.format in ('all','markdown'):
        path=args.output_dir/CATALOG
        path.write_text(catalog(rules),encoding='utf-8')
        print(path)
    if args.format == 'without-office':
        folder=args.output_dir/'without-office'
        folder.mkdir(exist_ok=True)
        for rule in rules:
            if rule['id'] in OPTIONAL_OFFICE:
                (folder/(rule['id']+'.kql')).write_text(without_office(rule),encoding='utf-8')
        print(folder)
    if args.format in ('all', 'arm'):
        path = args.output_dir / 'deploy-all.json'
        path.write_text(json.dumps(aggregate_template(rules),indent=2,ensure_ascii=False)+'\n', encoding='utf-8')
        print(path)
    if args.format == 'repeat-group':
        path=args.output_dir / 'deploy-repeat-group.json'
        path.write_text(json.dumps(repeat_group_template(rules),indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
        print(path)
    if args.format in ('all', 'csv'):
        path = args.output_dir / 'manifest.csv'
        with path.open('w', encoding='utf-8-sig', newline='') as file:
            export_csv(rules, file)
        print(path)
    print('Exports only: no Azure connection, rule deployment or enablement.')

if __name__ == '__main__':
    main()
