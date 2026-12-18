"""Optional, disabled Sentinel incident enrichment playbook; no role assignments."""
import json
from pathlib import Path
P=Path(__file__).resolve().parent
schema='https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#'
workflow_schema='https://schema.management.azure.com/providers/Microsoft.Logic/schemas/2016-06-01/workflowdefinition.json#'
def param(n):return "[parameters('%s')]"%n
# An existing Sentinel managed-identity connection is provided by the operator.
# Configure its association to this workflow identity after deployment if needed.
connection_name="[last(split(parameters('sentinelConnectionResourceId'), '/'))]"
connection={'connectionId':param('sentinelConnectionResourceId'),'connectionName':connection_name,
            'id':"[concat('/subscriptions/', subscription().subscriptionId, '/providers/Microsoft.Web/locations/', parameters('location'), '/managedApis/azuresentinel')]",
            'connectionProperties':{'authentication':{'type':'ManagedServiceIdentity'}}}
wfparams={'$connections':{'type':'Object','defaultValue':{}}}
args={'workspaceResourceId':'String','workspaceCustomerId':'String','resourceTenantId':'String','writeComment':'Bool','queryTemplate':'String'}
wfparams.update({k:{'type':v} for k,v in args.items()})
incident_id="@triggerBody()?['object']?['id']"
incident_name="@last(split(outputs('Incident_ID'),'/'))"
valid_scope="@and(not(empty(outputs('Incident_ID'))), startsWith(toLower(outputs('Incident_ID')),concat(toLower(parameters('workspaceResourceId')),'/providers/microsoft.securityinsights/incidents/')), startsWith(coalesce(triggerBody()?['object']?['properties']?['title'],''),'MG'))"
query="@replace(replace(parameters('queryTemplate'),'__INCIDENT_B64__',base64(last(split(outputs('Incident_ID'),'/')))),'__TENANT_B64__',base64(parameters('resourceTenantId')))"
actions={
  'Incident_ID':{'type':'Compose','inputs':incident_id,'runAfter':{}},
  'Check_scope':{'type':'If','expression':{'and':[{'equals':[valid_scope,True]}]},'runAfter':{'Incident_ID':['Succeeded']},
    'actions':{
      'Query_Graph':{'type':'Http','inputs':{'method':'POST','uri':"@concat('https://api.loganalytics.io/v1/workspaces/',parameters('workspaceCustomerId'),'/query')",'headers':{'Content-Type':'application/json'},'body':{'query':query,'timespan':'P7D'},'authentication':{'type':'ManagedServiceIdentity','audience':'https://api.loganalytics.io'}},'runAfter':{}},
      'Write_comment_if_enabled':{'type':'If','expression':{'and':[{'equals':["@parameters('writeComment')",True]},
          {'equals':["@empty(body('Query_Graph')?['error'])",True]},
          {'equals':["@empty(body('Query_Graph')?['partialError'])",True]},
          {'equals':["@empty(body('Query_Graph')?['tables']?[0]?['rows'])",False]}]},'runAfter':{'Query_Graph':['Succeeded']},'actions':{
         'Comment':{'type':'Http','inputs':{'method':'PUT',
          'uri':"@concat('https://management.azure.com',outputs('Incident_ID'),'/comments/',last(split(outputs('Incident_ID'),'/')),'?api-version=2025-09-01')",
          'headers':{'Content-Type':'application/json'},'authentication':{'type':'ManagedServiceIdentity','audience':'https://management.azure.com/'},
          'body':{'properties':{'message':"@concat('Graph account-linked 24h summary (requests, successful, writes, distinct apps, last request; zero does not establish absence): ',string(body('Query_Graph')?['tables']?[0]?['rows']))"}}},'runAfter':{}}
       },'else':{'actions':{}}}
    },'else':{'actions':{}}}
}
definition={'$schema':workflow_schema,'contentVersion':'1.0.0.0','parameters':wfparams,
 'triggers':{'Sentinel_incident':{'type':'ApiConnectionWebhook','inputs':{'body':{'callback_url':'@{listCallbackUrl()}'},'host':{'connection':{'name':"@parameters('$connections')['azuresentinel']['connectionId']"}},'path':'/incident-creation'}}},
 'actions':actions,'outputs':{}}
doc={'$schema':schema,'contentVersion':'1.0.0.0','parameters':{
 'playbookName':{'type':'string','defaultValue':'Graph-Incident-Enrichment-Disabled'},
 'location':{'type':'string','defaultValue':'[resourceGroup().location]'},
 'workspaceResourceId':{'type':'string'},'workspaceCustomerId':{'type':'string'},'resourceTenantId':{'type':'string'},
 'sentinelConnectionResourceId':{'type':'string','metadata':{'description':'Existing Sentinel API connection resource ID, configured for this workflow managed identity.'}},
 'writeComment':{'type':'bool','defaultValue':False}},
 'variables':{'queryTemplate':(P/'incident-enrichment.kql').read_text()},
 'resources':[{'type':'Microsoft.Logic/workflows','apiVersion':'2019-05-01','name':param('playbookName'),'location':param('location'),
 'identity':{'type':'SystemAssigned'},'properties':{'state':'Disabled','definition':definition,
 'parameters':{'$connections':{'value':{'azuresentinel':connection}},'queryTemplate':{'value':"[variables('queryTemplate')]"},
 **{k:{'value':param(k)} for k in args if k!='queryTemplate'}}}}]}
(P/'azuredeploy.json').write_text(json.dumps(doc,indent=2)+'\n')
