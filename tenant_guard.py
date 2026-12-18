"""Fail-closed resource-tenant preflight. Does not prove future tenant isolation."""
import json
import subprocess
import uuid
from pathlib import Path

QUERY=(Path(__file__).resolve().parent/'operations'/'03-tenant-boundary.kql').read_text()

def check_result(response, expected):
    """Reject empty/mixed/missing resource tenant results or partial query response."""
    expected=str(uuid.UUID(expected))
    if isinstance(response,dict):
        if response.get('error') or response.get('partialError'):
            raise ValueError('Query service returned error/partial response')
        tables=response.get('tables',[])
        response=[dict(zip([c['name'] for c in t['columns']],row)) for t in tables for row in t['rows']]
    if not isinstance(response,list) or len(response)!=1:
        raise ValueError('Expected exactly one tenant boundary row')
    row=response[0]
    tenants=row.get('KnownTenantIds')
    if isinstance(tenants,str):tenants=json.loads(tenants)
    if not isinstance(tenants,list):
        raise ValueError('Missing tenant inventory')
    if int(row.get('Events',0))<=0 or int(row.get('MissingTenant',-1))!=0 or len(tenants)!=1 or str(tenants[0]).lower()!=expected:
        raise ValueError('Mixed, absent or unconfirmed resource tenant. Deployment stopped.')
    return expected

def verify(customer_id, subscription, expected):
    result=subprocess.run(['az','monitor','log-analytics','query','--workspace',customer_id,
        '--subscription',subscription,'--analytics-query',QUERY,'--timespan','P14D','--output','json','--only-show-errors'],
        check=True,capture_output=True,text=True,timeout=180)
    return check_result(json.loads(result.stdout),expected)
