"""Group the reports of one incident into a "story" (several outlets, languages, a leak-site claim and its press coverage).

Rules (no AI): two reports belong to the same incident when, within 10 days, they name the same organisation
(victim of a claim or notice, or a proper name in the English headline) and their headlines share enough key
words; or when their English headlines are close enough on their own. Each record gets "cid" = id of the first
report of its story (only for stories with more than one report).
"""
import collections, datetime as dt, re

STOP = set("""a an the of to in on at for and or by with from after over amid as is are was were be been has have had its it this that new says said report reports reported
cyber cyberattack cyberattacks attack attacks attacked hack hacked hacker hackers hacking breach breaches data security incident incidents ransomware ransom
confirms confirmed investigates investigating hit hits suspected suspicious systems system company group firm giant software stolen theft leak leaked
customers customer information personal million thousands warns against following under via how what why who will may could not no more""".split())
GENERIC = set("""us usa u.s. uk eu europe european america american china chinese russia russian iran iranian israel israeli india indian japan japanese france french germany german italy italian spain spanish
canada canadian australia australian brazil korea korean north south ukraine ukrainian taiwan netherlands dutch belgium poland polish
government ministry police fbi cisa ncsc microsoft google apple amazon aws github linux windows android iphone ios cisco vmware fortinet ivanti citrix
monday tuesday wednesday thursday friday saturday sunday january february march april may june july august september october november december
breaking update exclusive video live watch photos ai llm zero-day cve black friday""".split())
PUBSUF = re.compile(r"\s+(?:[-|·–—]\s+[^-|·–—]{2,40})$")
TYPES = ('news', 'attack', 'claim', 'disclosure')
WINDOW = 10 * 86400

def ttl(r):
    t = r.get('title_en') or r.get('title') or ''
    for _ in range(2): t = PUBSUF.sub('', t)
    return t
# words that mean the same thing in headlines (translations vary): one form for matching
SYN = {'fridge': 'refrigeration', 'refrigerator': 'refrigeration', 'refrigerated': 'refrigeration', 'cooling': 'refrigeration', 'freezer': 'refrigeration',
       'blame': 'blame', 'blames': 'blame', 'blamed': 'blame', 'attribute': 'blame', 'attributes': 'blame', 'attributed': 'blame', 'accuses': 'blame', 'accused': 'blame', 'assigns': 'blame',
       'grocer': 'supermarket', 'grocery': 'supermarket', 'retailer': 'supermarket', 'store': 'shop', 'stores': 'shop', 'shops': 'shop',
       'pension': 'pension', 'pensions': 'pension', 'welfare': 'pension', 'hospital': 'hospital', 'hospitals': 'hospital', 'clinic': 'hospital'}
def stem(w):
    w = SYN.get(w, w)
    if len(w) > 4 and w.endswith('s') and not w.endswith('ss'): w = SYN.get(w[:-1], w[:-1])
    return w
def toks(t): return {stem(w) for w in re.findall(r"[a-z0-9][a-z0-9'&.-]*[a-z0-9]|[a-z0-9]", t.lower().replace('’', "'")) if w not in STOP and len(w) > 1}
def names(r):
    if r['type'] in ('claim', 'disclosure'):
        s = {(r.get('victim') or r.get('title') or '').lower().strip()}
        if r.get('domain'): s.add(r['domain'].lower().split('.')[0])
        return {x for x in s if len(x) >= 3}
    out = set()
    for m in re.finditer(r"\b([A-Z][A-Za-z0-9&'.-]+(?:\s+[A-Z][A-Za-z0-9&'.-]+){0,3})", ttl(r)):
        w = re.sub(r"'s$", '', m.group(1).strip(".'")).lower()
        if len(w) < 3 or w in STOP or w in GENERIC or all(x in GENERIC or x in STOP for x in w.split()): continue
        out.add(w)
        break               # the headline's first name is its subject; later names (round-ups, "hours after X") do not link stories
    return out
def ts(r):
    try: return dt.datetime.fromisoformat((r.get('t') or r.get('seen')).replace('Z', '+00:00')).timestamp()
    except Exception: return 0

def assign(records, now, days=30):
    """set "cid" on the recent records that share a story; returns {cid: [records]} for stories of 2+ reports"""
    lim = (now - dt.timedelta(days=days)).strftime('%Y-%m-%d')
    X = [r for r in records if r.get('type') in TYPES and (r.get('seen') or r.get('t') or '') >= lim]
    for r in X: r.pop('cid', None)
    par = list(range(len(X)))
    def f(i):
        while par[i] != i: par[i] = par[par[i]]; i = par[i]
        return i
    T = [toks(ttl(r)) for r in X]; N = [names(r) for r in X]; S = [ts(r) for r in X]
    idx = collections.defaultdict(list)
    for i, e in enumerate(N):
        for k in e: idx[k].append(i)
    for k, l in idx.items():
        if len(l) > 60: continue                       # a name in too many reports is not an incident key
        for a in range(len(l)):
            for b in range(a + 1, len(l)):
                i, j = l[a], l[b]
                if abs(S[i] - S[j]) > WINDOW: continue
                ci, cj = X[i]['type'] in ('claim', 'disclosure'), X[j]['type'] in ('claim', 'disclosure')
                if ci and cj: continue                 # two leak-site/notice records are separate events
                J = len(T[i] & T[j]) / max(1, len(T[i] | T[j]))
                if ci or cj or J >= 0.2: par[f(i)] = f(j)
    press = [i for i in range(len(X)) if X[i]['type'] in ('news', 'attack') and len(T[i]) >= 3]
    for a in range(len(press)):
        i = press[a]
        for j in press[a + 1:]:
            if abs(S[i] - S[j]) > WINDOW: continue
            I = len(T[i] & T[j])
            if I >= 3 and I / len(T[i] | T[j]) >= 0.4: par[f(i)] = f(j)
    g = collections.defaultdict(list)
    for i in range(len(X)): g[f(i)].append(X[i])
    out = {}
    for m in g.values():
        if len(m) < 2: continue
        m.sort(key=lambda r: (r.get('t') or '', r['id']))
        cid = m[0]['id']
        for r in m: r['cid'] = cid
        out[cid] = m
    return out
