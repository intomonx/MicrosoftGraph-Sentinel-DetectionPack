"""Generate the workbook ARM file from a subset of standalone query sources."""
import json
from pathlib import Path
P=Path(__file__).resolve().parent
ROOT=P.parent
items=[{'type':1,'content':{'json':'# Microsoft Graph investigation\nRead-only workspace queries. Verify the tenant boundary and connectors before investigation. Priority scores are heuristic; no rule or incident is modified.'},'name':'intro'}]
for file,title,visual in [
    ('01-log-health.kql','Ingestion health','table'),
    ('02-duplicate-requests.kql','Duplicate request IDs','table'),
    ('03-tenant-boundary.kql','Resource tenant boundary','table'),
    ('05-graph-risk-priority.kql','Graph risk priority — requires a sign-in source','table'),
    ('13-field-coverage.kql','Graph field population','table')]:
    items.append({'type':3,'content':{'version':'KqlItem/1.0','query':(ROOT/'operations'/file).read_text(),'size':0,'title':title,'queryType':0,'resourceType':'microsoft.operationalinsights/workspaces','crossComponentResources':['__WORKSPACE_RESOURCE_ID__'],'visualization':visual},'name':file})
notebook={'version':'Notebook/1.0','items':items,'isLocked':False,'fallbackResourceIds':['__WORKSPACE_RESOURCE_ID__']}
doc={'$schema':'https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#','contentVersion':'1.0.0.0',
     'parameters':{'workspaceResourceId':{'type':'string'},'location':{'type':'string','defaultValue':'[resourceGroup().location]'},'workbookName':{'type':'string','defaultValue':'[guid(parameters(\'workspaceResourceId\'), \'graph-investigation-v2\')]'}},
     'variables':{'notebookJson':json.dumps(notebook,ensure_ascii=False,separators=(',',':'))},
     'resources':[{'type':'Microsoft.Insights/workbooks','apiVersion':'2023-06-01','name':"[parameters('workbookName')]",'location':"[parameters('location')]",'kind':'shared','properties':{'displayName':'Microsoft Graph investigation and health','category':'sentinel','sourceId':"[parameters('workspaceResourceId')]",'version':'Notebook/1.0','serializedData':"[replace(variables('notebookJson'), '__WORKSPACE_RESOURCE_ID__', parameters('workspaceResourceId'))]"}}]}
(P/'azuredeploy.json').write_text(json.dumps(doc,indent=2)+'\n')

# Keep the separate health rule in sync with the same operational KQL.
health_path=ROOT/'operations/health-template.json'
health=json.loads(health_path.read_text())
health['resources'][0]['properties']['query']=(ROOT/'operations/01-log-health.kql').read_text().rstrip()+'\n| where Health != "Recent activity"\n| extend TimeGenerated=now()\n'
health_path.write_text(json.dumps(health,indent=2)+'\n')
