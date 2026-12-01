"""Benchmark: runs every model in MODELS on the 40 frozen CVEs (bench/cves40.json), applies the same guardrails as
production (cve_ai.check), scores against the hand-written reference labels (bench/gold.json) and writes
bench-results/results.json + results.md. Usage:  python3 scripts/cve_bench.py [qwen phi]"""
import json, os, sys, time
sys.path.insert(0, os.path.dirname(__file__))
import cve_ai

TASKS = [('env', 'IT / OT / both'), ('ast', 'ATT&CK for ICS asset type'), ('plt', 'ATT&CK Enterprise platform'),
         ('aff', 'Affected versions'), ('fix', 'Fixed version'), ('pat', 'Patch available'), ('wrk', 'Workaround available'),
         ('av', 'Attack vector'), ('auth', 'Authentication required')]


def score_types(pred, g):
    """correct = the first type given is one of the most specific acceptable ones, and none given is wrong"""
    return bool(pred) and pred[0] in g['prim'] and all(p in g['ok'] for p in pred)


def score_versions(pred, g):
    if not g['any'] and not g['ok']: return not pred
    if not g['any'] and not pred: return True
    has = lambda s, toks: any(t in s for t in toks)
    return (not g['any'] or any(has(p, g['any']) for p in pred)) and all(has(p, g['ok']) for p in pred)


def score(rec, g):
    out = {}
    for k in ('env', 'pat', 'wrk', 'av', 'auth'):
        if g[k] is not None: out[k] = rec[k] in g[k]
    if g['ast'] is not None: out['ast'] = score_types(rec['ast'], g['ast'])
    if g['plt'] is not None: out['plt'] = score_types(rec['plt'], g['plt'])
    if g['aff'] is not None: out['aff'] = score_versions([' '.join(o.values()) for o in rec['aff']], g['aff'])
    if g['fix'] is not None: out['fix'] = score_versions(rec['fix'], g['fix'])
    return out


def main(keys):
    root = os.path.join(os.path.dirname(__file__), '..')
    items = json.load(open(f'{root}/bench/cves40.json')); gold = json.load(open(f'{root}/bench/gold.json'))['labels']
    os.makedirs(f'{root}/bench-results', exist_ok=True)
    res = {'models': {}, 'per_cve': {}}
    for k in keys:
        try:
            eng = cve_ai.Engine(k)
        except Exception as ex:
            res['models'][k] = {'error': str(ex)}; continue
        t0, ok, n, drops, tried, invalid, secs = time.time(), {}, {}, {}, {}, 0, []
        eng.ask(items[0]['source'])                                        # warm-up (loads the system prompt into the cache)
        for it in items:
            t1 = time.time()
            try:
                raw = eng.ask(it['source'])
            except Exception as ex:
                invalid += 1; raw = {}
            secs.append(time.time() - t1)
            rec, d, t = cve_ai.check(raw, it['source'])
            for f in d: drops[f] = drops.get(f, 0) + d[f]; tried[f] = tried.get(f, 0) + t[f]
            sc = score(rec, gold[it['id']])
            for task, v in sc.items():
                ok[task] = ok.get(task, 0) + v; n[task] = n.get(task, 0) + 1
            res['per_cve'].setdefault(it['id'], {})[k] = {'raw': raw, 'kept': rec, 'score': sc}
            print(k, it['id'], {t: int(v) for t, v in sc.items()}, f'{secs[-1]:.1f}s', flush=True)
        res['models'][k] = {'name': cve_ai.MODELS[k]['name'], 'accuracy': {t: round(ok[t] / n[t], 3) for t in n}, 'n': n,
                            'dropped': drops, 'extracted': tried, 'invalid_json': invalid,
                            'sec_per_cve': round(sum(secs) / len(secs), 1), 'total_sec': round(time.time() - t0)}
    json.dump(res, open(f'{root}/bench-results/results.json', 'w'), indent=1, ensure_ascii=False)
    L = ['| Task | n | ' + ' | '.join(res['models'][k].get('name', k) for k in keys) + ' |', '|---|---|' + '---|' * len(keys)]
    for t, label in TASKS:
        accs = [res['models'][k].get('accuracy', {}).get(t) for k in keys]
        nn = next((res['models'][k]['n'].get(t) for k in keys if 'n' in res['models'][k]), '')
        L.append(f'| {label} | {nn} | ' + ' | '.join('—' if a is None else f'{a*100:.0f}%' for a in accs) + ' |')
    L.append('| Seconds per CVE | | ' + ' | '.join(str(res['models'][k].get('sec_per_cve', '—')) for k in keys) + ' |')
    L.append('| Strings dropped by the word-for-word check | | ' + ' | '.join(
        f"{sum(res['models'][k]['dropped'].values())}/{sum(res['models'][k]['extracted'].values())}" if 'dropped' in res['models'][k] else '—' for k in keys) + ' |')
    open(f'{root}/bench-results/results.md', 'w').write('\n'.join(L) + '\n')
    print('\n'.join(L))


if __name__ == '__main__':
    main(sys.argv[1:] or list(cve_ai.MODELS))
