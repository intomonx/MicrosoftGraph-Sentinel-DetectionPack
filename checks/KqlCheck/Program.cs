using Kusto.Language;
using Kusto.Language.Symbols;
using System.Text.Json;
using System.Text.RegularExpressions;

// Run from the repository root. No credentials, data or Azure connectivity used.
var columns = new Dictionary<string,JsonElement>();
foreach (var path in new[]{"schema-snapshot.json", "checks/extra-schemas.json"}) {
    var obj = JsonDocument.Parse(File.ReadAllText(path)).RootElement;
    if (obj.TryGetProperty("tables", out var tables)) obj = tables;
    foreach (var t in obj.EnumerateObject()) columns.Add(t.Name, t.Value.GetProperty("columns"));
}
var names = ("MicrosoftGraphActivityLogs SigninLogs AADNonInteractiveUserSignInLogs AADServicePrincipalSignInLogs "+
 "AADManagedIdentitySignInLogs ADFSSignInLogs AuditLogs AADRiskyUsers AADRiskyServicePrincipals OfficeActivity "+
 "IdentityInfo DeviceInfo UrlClickEvents EmailEvents AlertInfo AlertEvidence IntuneAuditLogs AzureActivity ThreatIntelIndicators "+
 "AADProvisioningLogs AADUserRiskEvents AADServicePrincipalRiskEvents CloudAppEvents BehaviorAnalytics DeviceNetworkEvents "+
 "DeviceProcessEvents SecurityAlert SecurityIncident EnrichedMicrosoft365AuditLogs NetworkAccessTraffic "+
 "GraphAPIAuditEvents EntraIdSignInEvents EntraIdSpnSignInEvents OAuthAppInfo").Split(' ');
if (names.Length != columns.Count) throw new Exception("Schema table list drift");
var symbols = names.Select(name => {
    var cols = columns[name.ToLowerInvariant()].EnumerateObject().Select(p => new ColumnSymbol(p.Name, p.Value.GetString() switch {
        "string" => ScalarTypes.String, "bool" => ScalarTypes.Bool, "datetime" => ScalarTypes.DateTime,
        "long" => ScalarTypes.Long, "int" => ScalarTypes.Int, "dynamic" => ScalarTypes.Dynamic,
        "real" => ScalarTypes.Real, _ => throw new Exception("Unknown type for " + name + "." + p.Name)
    })).ToArray();
    return new TableSymbol(name, cols);
}).ToArray();
var globals = GlobalState.Default.WithDatabase(new DatabaseSymbol("GraphPack", symbols));
// Prove that both a broken pipeline and an unresolved column fail this gate.
foreach (var invalid in new[]{"MicrosoftGraphActivityLogs | where (", "MicrosoftGraphActivityLogs | project MissingGraphColumn123"}) {
    if (!KustoCode.ParseAndAnalyze(invalid,globals).GetDiagnostics()
        .Any(d => string.Equals(d.Severity,"Error",StringComparison.OrdinalIgnoreCase)))
        throw new Exception("Negative control accepted: " + invalid);
}
Console.WriteLine("Negative controls passed for syntax and missing column.");
var failures = 0;
var checkedCount = 0;
var diagnostics = new HashSet<string>();
void Check(string label,string text,bool rule=false,bool correlation=false) {
    checkedCount++;
    if (string.IsNullOrWhiteSpace(text)) throw new Exception("Empty KQL " + label);
    var prelude = text.Contains("_GetWatchlist(")
        ? "let _GetWatchlist=(aliasName:string){datatable(SearchKey:string)[]};\n" : "";
    var projection = rule ? "\n| project TimeGenerated, AadTenantId, UserId, IPAddress, AppId, ServicePrincipalId, RequestId, ActorKey, SignInActivityId" +
            (correlation ? ", CtxAuthTime, CtxExactTokenMatch" : "") : "";
    var source = prelude + text.TrimEnd() + projection;
    var code = KustoCode.ParseAndAnalyze(source, globals);
    foreach (var d in code.GetDiagnostics()) {
        if (!string.Equals(d.Severity,"Error",StringComparison.OrdinalIgnoreCase)) continue;
        failures++;
        var line = source.Take(d.Start).Count(c=>c=='\n') + (prelude.Length>0 ? 0 : 1);
        if(diagnostics.Add($"{label}:{line} {d.Code} {d.Message}"))
            Console.WriteLine($"KQL ERROR {label}:{line} {d.Code} {d.Message}");
    }
}
var hunting = Directory.GetFiles("exports/without-office","*.kql");
if (hunting.Length != 15) throw new Exception("Missing optional hunting query");
foreach (var file in hunting) Check(file,File.ReadAllText(file),true);
foreach (var folder in new[]{"queries","correlations","operations","playbook","pivots","checks"}) {
    if(!Directory.Exists(folder)) continue;
    foreach(var path in Directory.EnumerateFiles(folder,"*.kql",SearchOption.AllDirectories).Order())
        Check(path,File.ReadAllText(path),folder is "queries" or "correlations",folder=="correlations");
}
foreach (var file in new[]{"operations/health-template.json","exports/deploy-repeat-group.json"}) {
    var data=JsonDocument.Parse(File.ReadAllText(file)).RootElement;
    var i=0;
    foreach(var resource in data.GetProperty("resources").EnumerateArray())
        Check(file+"#"+(++i),resource.GetProperty("properties").GetProperty("query").GetString()!,file.Contains("repeat-group"));
}
var readme = File.ReadAllText("README.md");
int block=0;
foreach (Match m in Regex.Matches(readme,@"```(?:kusto|kql)\r?\n([\s\S]*?)\r?\n```")) {
    var body=m.Groups[1].Value;
    if (body.StartsWith("let CorrelationAuth")) body="let Hits = MicrosoftGraphActivityLogs | extend NormalizedIP=IPAddress;\n"+body;
    Check("README.md#"+(++block),body);
}
Console.WriteLine($"Kusto.Language: {checkedCount} query checks against {names.Length} schemas, {failures} errors. Static analysis only.");
return failures==0 ? 0 : 1;
