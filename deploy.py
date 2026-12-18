#!/usr/bin/env python3
"""Guarded Azure CLI helper: dry-run by default. No rule is enabled here."""
import argparse, json, re, shlex, shutil, subprocess, sys, uuid
from tenant_guard import verify
from pathlib import Path
P=Path(__file__).resolve().parent
manifest={x['id']:x for x in json.loads((P/'manifest.json').read_text())}
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--subscription',required=True,help='Explicit Azure subscription ID/name')
parser.add_argument('--resource-group',required=True)
parser.add_argument('--workspace',required=True)
parser.add_argument('--resource-tenant-id',help='Expected Entra resource tenant GUID. Required with --validate/--apply; cannot be skipped.')
parser.add_argument('--rule',action='append',help='MG01, MG02, etc. Repeat for subset; --all for all 100')
parser.add_argument('--all',action='store_true',help='Select all candidates; all remain disabled')
mode=parser.add_mutually_exclusive_group()
mode.add_argument('--validate',action='store_true',help='Check tables/watchlists and ARM validation')
mode.add_argument('--apply',action='store_true',help='Preflight, validate and deploy selected rules DISABLED')
parser.add_argument('--skip-preflight',action='store_true',help='Skip table/watchlist API checks only after manually confirming query surface')
args=parser.parse_args()
if (not args.rule and not args.all) or (args.rule and args.all):
    parser.error('Select --rule MGxx (repeat) OR --all')
selected=list(manifest) if args.all else list(dict.fromkeys(x.upper() for x in args.rule))
if any(i not in manifest for i in selected):
    parser.error('Invalid rule ID; expected MG01 through MG100')
execute=args.validate or args.apply
if execute and not args.resource_tenant_id:parser.error("--resource-tenant-id is required for live preflight")
if args.resource_tenant_id:
    try:uuid.UUID(args.resource_tenant_id)
    except ValueError:parser.error("--resource-tenant-id must be a GUID")
if execute and not shutil.which('az'):
    sys.exit('Azure CLI not found. Install az and authenticate in the appropriate tenant.')
def run(cmd):
    print(shlex.join(cmd),flush=True)
    if execute:subprocess.run(cmd,check=True)
base=['--subscription',args.subscription]
ws=['--resource-group',args.resource_group,'--workspace-name',args.workspace]
if execute:
    print('Target subscription, workspace and current account (review before apply).')
    run(['az','account','show',*base,'--query','{id:id,tenantId:tenantId}'])
    output=subprocess.check_output(['az','monitor','log-analytics','workspace','show','--resource-group',args.resource_group,'--workspace-name',args.workspace,*base,'--query','id','-o','tsv'],text=True).strip()
    customer_id=subprocess.check_output(['az','monitor','log-analytics','workspace','show','--resource-group',args.resource_group,'--workspace-name',args.workspace,*base,'--query','customerId','-o','tsv'],text=True).strip()
    try:print('Verified resource tenant:',verify(customer_id,args.subscription,args.resource_tenant_id))
    except (ValueError,subprocess.CalledProcessError,subprocess.TimeoutExpired) as e:sys.exit('Resource tenant check failed: '+str(e))
else:
    output='<workspace-resource-id>'
    print('Dry run: live deployment requires --resource-tenant-id and resource-tenant query.')
if not args.skip_preflight:
    allsources=set(s for r in selected for s in manifest[r]['sources'])
    # MG02 and MG05 use union isfuzzy=true: check individual present source(s)
    # rather than assuming all five log categories are populated.
    optional={'SigninLogs','AADNonInteractiveUserSignInLogs','AADServicePrincipalSignInLogs','AADManagedIdentitySignInLogs','ADFSSignInLogs'}
    required=set(s for r in selected if r not in ('MG02','MG05') for s in manifest[r]['sources'])
    for source in sorted(allsources):
        if source.startswith('Watchlist:'):
            alias=source.split(':',1)[1]
            run(['az','rest','--method','get','--url',f'https://management.azure.com{output}/providers/Microsoft.SecurityInsights/watchlists/{alias}?api-version=2024-03-01',*base,'--query','name'])
        elif source not in optional or source in required:
            run(['az','monitor','log-analytics','workspace','table','show',*ws,'--name',source,*base,'--query','name'])
    for rid, candidates in [('MG02',sorted(optional)),('MG05',['SigninLogs','AADNonInteractiveUserSignInLogs'])]:
        if rid not in selected:continue
        if not execute:
            print(f'{rid}: require at least one queryable sign-in table from: {", ".join(candidates)}')
            continue
        available=[]
        for src in candidates:
            c=subprocess.run(['az','monitor','log-analytics','workspace','table','show',*ws,'--name',src,*base,'--query','name'],capture_output=True,text=True)
            if c.returncode==0:available.append(src)
        if not available:sys.exit(f'{rid} has no resolvable sign-in source; check connector and permissions.')
for rid in selected:
    print(f'\n{rid}: {manifest[rid]["title"]} (DISABLED)')
    shared=['--resource-group',args.resource_group,'--template-file',str(P/manifest[rid]['template']),'--parameters',f'workspaceName={args.workspace}','enabled=false',*base]
    run(['az','deployment','group','validate',*shared])
    if args.apply:
        run(['az','deployment','group','create','--mode','Incremental',*shared])
    elif not execute:
        print('Apply only after query testing: '+shlex.join(['az','deployment','group','create','--mode','Incremental',*shared]))
print('\nDone. No rules enabled; an existing enabled rule may be disabled by redeployment. Review and enable each approved rule manually.')
