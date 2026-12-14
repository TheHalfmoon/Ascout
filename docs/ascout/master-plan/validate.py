"""Offline consistency and negative controls. No authority to qualify a release."""
import json
import re
from copy import deepcopy
from pathlib import Path

root = Path(__file__).resolve().parent
required = """portfolio-repositories source-inventory capability-matrix source-transplant-ledger
language-support-matrix security-engine-matrix test-engine-matrix model-evaluation-matrix
competitive-matrix evidence-contracts dependency-graph work-orders benchmark-plan release-gates
architecture-decisions baseline-benchmark repository-state graph-probe artemis-delta research-links""".split()

def require(condition, message):
    if not condition:
        raise ValueError(message)

def validate(data):
    state = data['repository-state']
    base = state['base']
    require(base == 'f9b539c6449277fa6c25021cd7a94ae5bf093b88', 'baseline')
    sha = re.compile('[a-f0-9]{40}')
    refs = {str(p['number']): p['sha'] for p in state['pulls']}
    refs['main'] = base
    require(all(sha.fullmatch(h) for h in refs.values()), 'PR revision')
    orders = data['work-orders']
    graph = data['dependency-graph']
    require(len(orders) == len(graph['prerequisites']) == 23, 'order count')
    finish = {}
    for order in orders:
        key, prior = order['id'], order['depends']
        require(key not in finish and all(p in finish for p in prior), 'dependency order')
        require(graph['prerequisites'][key] == prior, 'graph disagreement')
        require(order['revision'] == refs[order['ref']], 'source pin')
        require(all(order[f] for f in 'objective files preserve copy steps tests security performance acceptance rollback evidence'.split()), 'missing field')
        if order['ref'] != 'main':
            delta = next(p['delta'] for p in state['pulls'] if str(p['number']) == order['ref'])
            require(set(order['files']) <= set(delta), 'PR paths')
            if key in {'G','H','I'}:
                require(order['files'] == delta, 'incomplete PR scope')
        elif (root / '../../../src').is_dir():
            require(all((root / '../../..' / f).is_file() for f in order['files']), 'missing source')
        finish[key] = max((finish[p] for p in prior), default=0) + order['estimateDays']
    require(max(finish.values()) == finish['Z'] == graph['days'], 'schedule')
    require(sum(o['estimateDays'] for o in orders) == graph['effort'], 'effort')
    path = graph['critical']
    require(path[-1]=='Z' and all(a in graph['prerequisites'][b] for a,b in zip(path,path[1:])), 'chain')
    require(sum(o['estimateDays'] for o in orders if o['id'] in path)==graph['days'], 'chain length')
    require({d['order'] for d in data['architecture-decisions']} == finish.keys(), 'decisions')
    require(all(r['order'] in finish and not r['measured'] for r in data['competitive-matrix']), 'comparison')
    require(all(r['revision'] in refs.values() for r in data['capability-matrix']), 'capability pin')
    require(len(data['portfolio-repositories']) == 88, 'portfolio')
    require(all(r['visibility']=='public' or set(r)=={'id','visibility','depth'} for r in data['portfolio-repositories']), 'disclosure')
    inventory = data['source-inventory']['observed']
    require(len({s['repository'] for s in inventory})==len(inventory)==99, 'inventory')
    for s in inventory + data['source-transplant-ledger']:
        require(sha.fullmatch(s['revision']), 'donor pin')
    require(all(s['clearance'].startswith('HOLD') for s in inventory), 'donor admission')
    for source in inventory:
        require(source['treeQueryRef']==source['revision'], 'query selector')
        if not source['truncated']:
            tree = source['reconstructedRootTree']
            require(sha.fullmatch(tree) and tree != source['revision'], 'tree identity')
    require(data['evidence-contracts']['frozen']==['ReceiptV1','ClaimAssessmentV1'], 'contracts')
    require(len(data['benchmark-plan']['tracks'])==20, 'benchmark design')
    result = data['baseline-benchmark']
    require(result['source_identity'].split(':')[0]==base and not result['source_drifted'], 'benchmark identity')
    require(sum(t['cases_passed'] for t in result['tracks']) == sum(t['cases_total'] for t in result['tracks']) == 95, 'benchmark totals')
    require(data['release-gates']['production']=='NO-GO', 'release')
    require(data['release-gates']['implementation']=='NO-GO from plan alone', 'implementation')
    gates = data['release-gates']['gates']
    ids = {'design','ci','native','contracts','source','review','release'}
    require(len(gates)==len(ids) and {g['id'] for g in gates}==ids, 'gate set')
    require(all(g['status']=='pending' and g['requiredEvidence'] for g in gates), 'unsupported approval')

if __name__ == '__main__':
    data = {k:json.loads((root/(k+'.json')).read_text('utf8')) for k in required}
    validate(data)
    for group,key,value in [('work-orders','depends',['Z']),('work-orders','revision','0'*40),
                            ('source-transplant-ledger','revision','HEAD'),('release-gates','production','GO'),
                            ('release-gates','implementation','GO'),('release-gates','gates',[]),
                            ('work-orders','files',data['work-orders'][0]['files'][:1]),
                            ('source-inventory','reconstructedRootTree',data['source-inventory']['observed'][0]['revision'])]:
        bad = deepcopy(data)
        row = bad[group] if isinstance(bad[group],dict) else bad[group][0]
        if group=='source-inventory':
            row = row['observed'][0]
        row[key] = value
        try:
            validate(bad)
        except ValueError:
            continue
        raise RuntimeError('negative control escaped: '+key)
    print('PASS: 20 JSON artifacts, 23 orders, DAG and eight negative controls. Consistency only.')
