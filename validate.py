"""Offline structural checks only; does not parse KQL semantics or contact Azure."""
import json,re,uuid,sys
from export_pack import aggregate_template
from pathlib import Path
P=Path(__file__).resolve().parent
m=json.loads((P/'manifest.json').read_text())
def seconds(d):
    v=re.fullmatch(r'P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?)?',d)
    assert v,d
    dd,hh,mm=[int(x or 0) for x in v.groups()]
    return dd*86400+hh*3600+mm*60
def balanced(q):
    # Ignore Kusto // comments and strings including verbatim @"..." literals.
    stack=[]; i=0; quote=None; verbatim=False
    while i<len(q):
        c=q[i]
        if quote:
            if c==quote:
                if i+1<len(q) and q[i+1]==quote and verbatim:i+=2;continue
                quote=None
            elif c=='\\' and not verbatim:i+=2;continue
            i+=1;continue
        if q.startswith('//',i):
            end=q.find('\n',i); i=len(q) if end<0 else end+1;continue
        if c in "\"'":
            quote=c;verbatim=i>0 and q[i-1]=='@';i+=1;continue
        if c in '([{':stack.append(c)
        if c in ')]}':
            assert stack and stack.pop()=='([{'[')]}'.index(c)], (i,c)
        i+=1
    assert not stack and quote is None,(stack,quote)
def main():
    ids=[f'MG{i:02}' for i in range(1,101)]
    assert [x['id'] for x in m]==ids
    assert len(set(r['guid'] for r in m))==100
    assert len(list((P/'templates').glob('*.json')))==100
    assert len(list((P/'queries').glob('*.kql')))==100
    assert len(list((P/'correlations').glob('*.kql')))==100
    aggregate=aggregate_template(m)
    assert len(aggregate['resources'])==100
    assert aggregate['parameters']['enabled']['defaultValue'] is False
    queries=set()
    normalized=set()
    correlations=set()
    readme=(P/"README.md").read_text()
    for i,r in enumerate(m):
        path=P/r['template']; data=json.loads(path.read_text());q=(P/r['detection']).read_text();cq=(P/r['correlation']).read_text()
        assert data['parameters']['enabled']['defaultValue'] is False
        assert len(data['resources'])==1
        rr=data['resources'][0]; props=rr['properties']
        assert rr==aggregate['resources'][i]
        assert str(uuid.UUID(r['guid'])) in rr['name']
        assert rr['kind']=='Scheduled'
        assert props['query']==q
        assert props['enabled']=="[parameters('enabled')]"
        assert props['severity'] in ('High','Medium','Low','Informational')
        assert 300<=seconds(props['queryFrequency'])<=seconds(props['queryPeriod'])<=14*86400
        assert q not in queries
        queries.add(q)
        signature=re.sub(r"\s+"," ",re.sub(r"^\s*//.*$","",q,flags=re.M)).strip()
        assert signature not in normalized, (r["id"],"duplicate detection query")
        normalized.add(signature)
        assert cq not in correlations, (r["id"],"duplicate correlation query")
        correlations.add(cq)
        assert "MicrosoftGraphActivityLogs" in q and "TimeGenerated" in q
        assert "let Hits = materialize(" in cq and "CorrelationAuth" in cq
        prefix,final=q.rsplit(';\n',1)
        assert cq.startswith(prefix+';\nlet Hits = materialize(\n'+final.strip()+'\n);\n')
        for src in r['sources']:
            if src.startswith('Watchlist:'):
                alias=src.split(':',1)[1]
                assert alias in q and (P/'watchlists'/f'{alias}.csv').exists()
            else:assert re.search(r'\b'+re.escape(src)+r'\b',q), (r['id'],src)
        for query in (q,cq):
            try:balanced(query)
            except AssertionError as e:raise AssertionError(f"{r['id']} lexical balance: {e}")
        assert readme.count(f'<a id="{r["id"].lower()}"></a>')==1
        assert readme.count(f']({r["template"]})')==1
        assert readme.count(f']({r["detection"]})')==1
        assert readme.count(f']({r["correlation"]})')==1
        assert q.strip() not in readme
        assert cq.strip() not in readme
    assert len(re.findall(r"^\| MG\d{2,3} \|", (P/"REVIEW.md").read_text(),re.M))==100
    assert (P/"README.md").stat().st_size<500*1024
    assert (P/"docs"/"CORRELATION-CATALOG.md").stat().st_size<1024
    print('PASS: 100 unique use cases, 100 JSON scheduled-rule templates, 100 detection KQL and 100 authentication correlation KQL files.')
    print('PASS: manifest IDs, deterministic GUIDs, exact query embedding, on-demand aggregate/individual equivalence and disabled defaults.')
    print('PASS: no exact normalized detection duplicates or identical correlation queries; one README section/link set per rule, no full per-rule query copies.')
    print('PASS: supported severity enum, 5m-14d schedule bounds, declared source/watchlist presence, README anchors and lexical balance.')
    print('LIMITATION: no live Azure subscription or Kusto language service; no ARM provider validation, KQL compile/runtime, source availability, permission, alert grouping, or detection-efficacy testing performed.')
    print('Review all 100 rules and run in tenant Logs before Azure deployment. Defender data/risk logs and configured watchlists are conditional dependencies.')

if __name__ == '__main__':
    main()
