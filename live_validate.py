#!/usr/bin/env python3
"""Read-only, opt-in query-surface validation for an existing Sentinel workspace.

This does not enable/deploy any rule. Azure Log Analytics query execution can
incur costs. Run only against an approved workspace with query permissions.
"""
import argparse,json,shutil,subprocess,sys,uuid
from pathlib import Path
ROOT=Path(__file__).resolve().parent
RULES={r['id']:r for r in json.loads((ROOT/'manifest.json').read_text())}
REQUIRED={'TimeGenerated','UserId','IPAddress','AppId','AadTenantId','ServicePrincipalId','ActorKey','RequestId','SignInActivityId'}
p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--workspace-id',required=True,help='Log Analytics workspace customerId (GUID), not resource path')
p.add_argument('--subscription',required=True,help='Explicit Azure subscription')
choice=p.add_mutually_exclusive_group(required=True)
choice.add_argument('--rule',action='append',help='MG01 etc.; can repeat')
choice.add_argument('--all',action='store_true')
choice.add_argument('--extras',action='store_true',help='Check the operational queries, Sentinel pivots and synthetic route cases')
p.add_argument('--correlation',action='store_true',help='Check correlation queries instead of detection queries; requires an Entra sign-in source')
p.add_argument('--execute',action='store_true',help='Actually send read-only schema queries to Azure. Default prints a plan.')
p.add_argument('--count',action='store_true',help='Additionally evaluate aggregate row count (may scan much more; no individual rows returned)')
p.add_argument('--timeout',type=int,default=180)
a=p.parse_args()
try:uuid.UUID(a.workspace_id)
except ValueError:p.error('--workspace-id must be a workspace customer ID GUID')
extras={str(f.relative_to(ROOT)):f for f in sorted((ROOT/'operations').glob('*.kql'))+sorted((ROOT/'pivots').glob('*.kql'))+[ROOT/'checks/routes.kql'] if 'defender-workload-token' not in f.name}
if a.extras and a.correlation:p.error('--correlation is for rule queries only')
ids=list(extras) if a.extras else list(RULES) if a.all else list(dict.fromkeys(x.upper() for x in a.rule))
if not a.extras and any(r not in RULES for r in ids):p.error('Use MG01 through MG100.')
if a.count and not a.execute:p.error('--count requires --execute')
if a.execute and not shutil.which('az'):sys.exit('Azure CLI is not installed. Run in an approved Azure CLI environment.')
def invoke(query,period):
    cmd=['az','monitor','log-analytics','query','--workspace',a.workspace_id,'--subscription',a.subscription,
         '--analytics-query',query,'--timespan',period,'--output','json','--only-show-errors']
    result=subprocess.run(cmd,capture_output=True,text=True,timeout=a.timeout)
    if result.returncode:raise RuntimeError(result.stderr.strip()[:1500] or f'az exited {result.returncode}')
    return json.loads(result.stdout)
def rows(resp):
    # CLI commonly returns a list of objects. Handle raw table response too.
    if isinstance(resp,list):return resp
    if isinstance(resp,dict) and ('error' in resp or resp.get('partialError')):
        raise RuntimeError('Query response contains a service error or partial error.')
    if isinstance(resp,dict) and 'tables' in resp:
        out=[]
        for t in resp['tables']:
            cols=[x['name'] for x in t['columns']]
            out.extend(dict(zip(cols,row)) for row in t['rows'])
        return out
    raise RuntimeError('Unrecognized query result structure.')
failed=0
for rid in ids:
    if a.extras:
        path=extras[rid]
        period='P91D' if path.name=='04-long-baseline.kql' else 'P14D'
    else:
        r=RULES[rid]
        path=ROOT/r['correlation' if a.correlation else 'detection']
        period=r['period']
    if a.correlation and period not in ('P7D','P14D'):period='P7D'
    query=path.read_text().rstrip()
    print(f'{rid}: {path.relative_to(ROOT)}; query period={period}; plan: getschema'+(' and count' if a.count else ''),flush=True)
    if not a.execute:continue
    try:
        cols={str(row.get('ColumnName','')) for row in rows(invoke(query+'\n| getschema',period))}
        if not any(cols):raise RuntimeError('Query returned no column names')
        missing=set() if a.extras else REQUIRED-cols
        if a.correlation:missing|={'CtxExactTokenMatch','CtxAuthTime'}-cols
        if missing:raise RuntimeError('Missing expected output columns: '+', '.join(sorted(missing)))
        print('  PASS: query service returned expected schema; not proof of efficacy.')
        if a.count:
            result=rows(invoke(query+'\n| count',period))
            if len(result)!=1:raise RuntimeError('No single count returned')
            count=result[0].get('Count',result[0].get('Count_'))
            if count is None:raise RuntimeError('Count column unavailable')
            if rid=='checks/routes.kql' and int(count)!=0:raise RuntimeError('Synthetic route test failed')
            print('  Result count:',count)
    except (RuntimeError,subprocess.TimeoutExpired,ValueError,KeyError) as e:
        failed+=1;print(f'  FAIL/UNVERIFIED: {e}',file=sys.stderr,flush=True)
if a.execute:
    print(f'Completed {len(ids)} query checks; {failed} failed/unverified. No rule deployed or enabled.')
    sys.exit(1 if failed else 0)
print('Dry run only. Pass --execute after confirming workspace, licensing, data access and query cost.')
