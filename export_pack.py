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

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--format', choices=('all', 'arm', 'csv','repeat-group'), default='all')
    parser.add_argument('--output-dir', type=Path, default=P / 'exports')
    args = parser.parse_args()
    rules = manifest()
    args.output_dir.mkdir(parents=True, exist_ok=True)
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
