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
    for m in re.finditer(r"\b([A-ZÀ-Ý][\w&'.-]+(?:\s+[A-ZÀ-Ý][\w&'.-]+){0,3})", ttl(r)):
        w = re.sub(r"'s$", '', m.group(1).strip(".'")).lower()
        if len(w) < 3 or w in STOP or w in GENERIC or all(x in GENERIC or x in STOP for x in w.split()): continue
        out.add(w)
        break               # the headline's first name is its subject; later names (round-ups, "hours after X") do not link stories
    return out
def ts(r):
    try: return dt.datetime.fromisoformat((r.get('t') or r.get('seen')).replace('Z', '+00:00')).timestamp()
    except Exception: return 0

LEGAL = re.compile(r"\b(inc|incorporated|ltd|limited|llc|plc|sa|s\.a|spa|s\.p\.a|ag|gmbh|nv|bv|corp|corporation|co|company|group|groupe|gruppo|holdings?|the)\b\.?", re.I)
VSTOP = GENERIC | {'government', 'ministry', 'city', 'council', 'hospital', 'police', 'university', 'company', 'retailer', 'supermarket',
                   'bank', 'school', 'customers', 'users', 'partial', 'unknown', 'none', 'n/a', 'u s', 'ai', 'ai powered', 'breaking', 'exclusive', 'watch', 'revealed'}
def vnorm(name):
    """organisation name -> matching key: no accents, legal suffixes or punctuation ("Nestlé S.A." -> "nestle")"""
    import unicodedata
    n = unicodedata.normalize('NFKD', str(name or '')).encode('ascii', 'ignore').decode().lower()
    n = re.sub(r"\s+-\s+(partial|full|leak|data|update).*$", '', n)          # leak-site suffixes ("Nestle - Partial")
    n = re.sub(r"'s\b", '', n)
    n = LEGAL.sub(' ', n)
    n = re.sub(r"[^a-z0-9]+", ' ', n).strip()
    return '' if len(n) < 3 or n in VSTOP else n

def vkeys(r):
    """keys of the affected organisation: AI triage ("vic"), victim of a claim/notice, its web domain, else the headline subject"""
    if r.get('type') == 'news' and r.get('nk') in ('n', 'x'): return set()      # cyber news (or not cyber), not an incident
    ks = set()
    if r.get('vic'): ks.add(vnorm(r['vic']))
    if r.get('type') in ('claim', 'disclosure', 'attack'):
        ks.add(vnorm(r.get('victim') or r.get('title')))
        if r.get('domain'): ks.add(vnorm(r['domain'].split('.')[0]))
    if not ks or ks == {''}:
        ks |= {vnorm(x) for x in names(r)}
    return {k for k in ks if k}

GAP = 14 * 86400        # reports of one organisation less than 14 days apart form one story

def assign(records, now, days=45):
    """set "cid" on recent records that share a story; returns {cid: [records]} for stories of 2+ reports.
    Reports are grouped by the affected organisation (AI triage or victim field), chaining reports less than 14 days
    apart; items the triage classed as cyber news are never grouped."""
    lim = (now - dt.timedelta(days=days)).strftime('%Y-%m-%d')
    X = [r for r in records if r.get('type') in TYPES and (r.get('seen') or r.get('t') or '') >= lim]
    for r in X: r.pop('cid', None)
    X = [r for r in X if not (r.get('type') == 'news' and r.get('nk') in ('n', 'x'))]
    par = list(range(len(X)))
    def f(i):
        while par[i] != i: par[i] = par[par[i]]; i = par[i]
        return i
    S = [ts(r) for r in X]; K = [vkeys(r) for r in X]
    # press items not triaged yet: the best-known affected organisation named in the headline
    known = collections.Counter(k for r, ks in zip(X, K) if r.get('vic') or r.get('type') != 'news' for k in ks if len(k) >= 4)
    for i, r in enumerate(X):
        if r.get('type') == 'news' and not r.get('nk'):
            h = ' ' + vnorm(ttl(r)) + ' '
            hit = [k for k in known if ' ' + k + ' ' in h]
            if hit: K[i] = {max(hit, key=lambda k: known[k])}
    idx = collections.defaultdict(list)
    for i, ks in enumerate(K):
        for k in ks: idx[k].append(i)
    for k, l in idx.items():
        l.sort(key=lambda i: S[i])
        for a, b in zip(l, l[1:]):
            if S[b] - S[a] <= GAP: par[f(a)] = f(b)
    # items with no organisation at all: close English headlines
    T = [toks(ttl(r)) if not K[i] else set() for i, r in enumerate(X)]
    press = [i for i in range(len(X)) if not K[i] and X[i]['type'] == 'news' and len(T[i]) >= 3]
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
