# Sentinel investigation workbook

[azuredeploy.json](azuredeploy.json) is an optional Azure Monitor workbook ARM template. It includes ingestion latency, duplicate requests, tenant boundary, risk scoring and Graph-field population panels. Pass the existing workspace's full resource ID, resource-group location and unique workbook GUID if needed. Validate first; deploy to an approved workspace with workbook-write permissions. Viewing queries requires access to the workspace and relevant tables. No rule is enabled and no permissions are changed. The workbook JSON is generated from maintained operational queries using `python3 workbook/build_workbook.py`. Live workbook rendering is not verified here.

Microsoft resource reference: https://learn.microsoft.com/en-us/azure/templates/microsoft.insights/workbooks
