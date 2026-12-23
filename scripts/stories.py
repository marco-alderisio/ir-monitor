"""Group the reports of one incident into a "story" (several outlets, languages, a leak-site claim and its press coverage).

Rules (no AI): two reports belong to the same incident when, within 10 days, they name the same organisation
(victim of a claim or notice, or a proper name in the English headline) and their headlines share enough key
words; or when their English headlines are close enough on their own. Each record gets "cid" = id of the first
report of its story (only for stories with more than one report).
A headline that describes the victim without naming it ("Australian supermarket giant") is matched to the named
organisation it must be (see resolve); the result is kept as "vo" ("" when no single organisation fits).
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
    n = trim_org(n)
    return '' if len(n) < 3 or n in VSTOP else n

# "Aldi Australia" = "Aldi", "Ahold Delhaize USA" = "Ahold Delhaize": a country or region after the name is dropped, unless
# what is left is only common words or a government body ("Bank Australia", "Foreign Affairs Canada" stay as they are)
ORG_GEO = re.compile(r"\s+(australia|new zealand|nz|uk|united kingdom|great britain|ireland|us|usa|united states|america|north america|canada|"
                     r"france|germany|deutschland|italy|italia|spain|espana|portugal|belgium|netherlands|nederland|switzerland|austria|poland|"
                     r"india|japan|china|singapore|malaysia|indonesia|philippines|thailand|south africa|brazil|brasil|mexico|argentina|chile|"
                     r"europe|emea|apac|asia pacific|asia|latam|international|global|worldwide)$")
ORG_PRE = re.compile(r"^(the)\s+")
ORG_COMMON = set('bank post university college council hospital airport airline school police government city state museum library insurance '
                 'telecom energy water health home affairs foreign interior labor labour trade culture defence defense finance justice education '
                 'department ministry office agency golf'.split())
def trim_org(n):
    for rx in (ORG_PRE, ORG_GEO):
        m = rx.sub('', n).strip()
        if m != n and len(m) >= 3 and m not in VSTOP and m.split()[-1] not in ('of', 'and', 'the', 'de', 'du', 'des', 'for') and not set(m.split()) & {'department', 'ministry', 'office', 'agency', 'affairs'} and not set(m.split()) <= ORG_COMMON:
            n = m
    return n

def vkeys(r):
    """keys of the affected organisation: AI triage ("vic"), victim of a claim/notice, its web domain, else the headline subject"""
    if r.get('type') == 'news' and r.get('nk') in ('n', 'x'): return set()      # cyber news (or not cyber), not an incident
    ks = set()
    if 'vo' in r:                                   # victim described, not named: the organisation it was matched to, if any
        return {vnorm(r['vo'])} - {''}
    if r.get('vic'): ks.add(vnorm(r['vic']))
    if r.get('type') in ('claim', 'disclosure', 'attack'):
        ks.add(vnorm(r.get('victim') or r.get('title')))
        if r.get('domain'): ks.add(vnorm(r['domain'].split('.')[0]))
    if not ks or ks == {''}:
        ks |= {vnorm(x) for x in names(r)}
    return {k for k in ks if k}


# ---------- headlines that do not name the organisation ("Australian supermarket giant", "Australia's largest grocer") ----------
# The triage model then reports a description instead of a name. Such a description is matched to the named organisation
# whose reports of the previous 3 weeks use the same country and the same kind of business; it must be the only good match
# (at least 3 times more reports than the next one). Otherwise the item stays unattributed: it is never given a guess.
GEO = {'australia': 'australia', 'australian': 'australia', 'aus': 'australia', 'aussie': 'australia', 'sydney': 'australia', 'melbourne': 'australia',
       'france': 'france', 'french': 'france', 'paris': 'france', 'uk': 'uk', 'british': 'uk', 'britain': 'uk', 'england': 'uk', 'scotland': 'uk', 'london': 'uk',
       'germany': 'germany', 'german': 'germany', 'us': 'us', 'usa': 'us', 'american': 'us', 'america': 'us', 'italy': 'italy', 'italian': 'italy',
       'spain': 'spain', 'spanish': 'spain', 'canada': 'canada', 'canadian': 'canada', 'nz': 'new zealand', 'zealand': 'new zealand', 'kiwi': 'new zealand',
       'belgium': 'belgium', 'belgian': 'belgium', 'dutch': 'netherlands', 'netherlands': 'netherlands', 'europe': 'europe', 'european': 'europe',
       'japan': 'japan', 'japanese': 'japan', 'india': 'india', 'indian': 'india', 'indonesia': 'indonesia', 'indonesian': 'indonesia', 'ireland': 'ireland', 'irish': 'ireland',
       'switzerland': 'switzerland', 'swiss': 'switzerland', 'poland': 'poland', 'polish': 'poland', 'turkey': 'turkey', 'turkish': 'turkey', 'brazil': 'brazil', 'brazilian': 'brazil',
       'mexico': 'mexico', 'mexican': 'mexico', 'china': 'china', 'chinese': 'china', 'korea': 'korea', 'korean': 'korea', 'russia': 'russia', 'russian': 'russia'}
SIZEW = set("""giant giants largest biggest big major top leading main national chain chains network networks group firm company companies operator brand
multinational popular well known renowned globally global largest second third""".split())
LINK = {'of', 'the', 'a', 'an', 'in', 'and', 'its', 's', 'one', 'new'}
KIND = {'supermarket': 'supermarket', 'supermarkets': 'supermarket', 'grocer': 'supermarket', 'grocers': 'supermarket', 'grocery': 'supermarket',
        'retailer': 'supermarket', 'retailers': 'supermarket', 'retail': 'supermarket', 'hypermarket': 'supermarket', 'hypermarkets': 'supermarket',
        'store': 'supermarket', 'stores': 'supermarket', 'shop': 'supermarket', 'shops': 'supermarket',
        'bank': 'bank', 'banks': 'bank', 'lender': 'bank', 'hospital': 'hospital', 'hospitals': 'hospital', 'clinic': 'hospital', 'airline': 'airline', 'airlines': 'airline',
        'airport': 'airport', 'insurer': 'insurer', 'telco': 'telecom', 'telecom': 'telecom', 'carrier': 'telecom', 'university': 'university', 'council': 'council',
        'school': 'school', 'schools': 'school', 'brewer': 'brewer', 'brewery': 'brewer', 'dairy': 'dairy', 'food': 'food', 'meat': 'meat', 'processor': 'processor',
        'manufacturer': 'manufacturer', 'maker': 'manufacturer', 'producer': 'producer', 'distributor': 'distributor', 'logistics': 'logistics', 'pharmacy': 'pharmacy',
        'utility': 'utility', 'energy': 'energy', 'water': 'water', 'post': 'post', 'postal': 'post', 'carmaker': 'carmaker', 'automaker': 'carmaker'}
def _w(t): return re.findall(r"[a-z0-9]+", str(t or '').lower().replace("’s", ' ').replace("'s", ' ').replace('’', "'"))
def descriptor(v):
    """(countries, kinds of business) when the victim given is a description with no name in it, else None"""
    geo, kind, size = set(), set(), False
    for w in _w(v):
        if w in GEO: geo.add(GEO[w])
        elif w in KIND: kind.add(KIND[w])
        elif w in SIZEW: size = True
        elif w in LINK or w.isdigit(): continue
        else: return None                                    # a word that is neither: a name ("Perry Local Schools")
    if not geo and not kind: return None
    # "Australia Post", "Indian Bank", "Bank of England" are names: a capitalised business word with no "giant", "largest"…
    # A description has a lower-case or plural business word ("Australian supermarket", "supermarkets") or a size word.
    if kind and not size:
        ws = re.findall(r"[A-Za-z]+", str(v))
        if all(w[0].isupper() for w in ws if w.lower() in KIND and not w.lower().endswith('s')) and any(not w.lower().endswith('s') for w in ws if w.lower() in KIND):
            return None
    if not kind and not size and len(_w(v)) > 1: return None
    return geo, kind
def profile(r):
    out = set()
    for w in _w(ttl(r)):
        if w in GEO: out.add('g:' + GEO[w])
        elif w in KIND: out.add('k:' + KIND[w])
        elif w not in STOP and w not in SIZEW and len(w) > 2: out.add(stem(w))
    return out
FILLER = {'cyberattack', 'cyber', 'attack', 'hack', 'hacker', 'after', 'amid', 'online'}

def resolve(X, S):
    """{index: organisation name} for reports that describe the victim without naming it"""
    named, disp, desc = collections.defaultdict(list), {}, {}
    for i, r in enumerate(X):
        if r.get('type') == 'news':
            v = r.get('vic')
            if not v: continue
            d = descriptor(v)
            if d is not None: desc[i] = d; continue
        else: v = r.get('victim') or r.get('title')
        k = vnorm(v)
        if k: named[k].append(i); disp.setdefault(k, collections.Counter())[v] += 1
    P = {i: profile(X[i]) for l in named.values() if len(l) >= 3 for i in l}
    out = {}
    for i, (geo, kind) in desc.items():
        h = profile(X[i])
        G = {'g:' + g for g in geo} | {w for w in h if w.startswith('g:')}          # the country may be in the headline only
        K = {'k:' + k for k in kind} or {w for w in h if w.startswith('k:')}    # from the headline, every business named must fit ("banks and supermarkets" fits none)
        if not G or not K: continue                                                   # "supermarket" alone is too vague
        best = []
        for k, l in named.items():
            l = [j for j in l if S[i] - 21 * 86400 <= S[j] <= S[i] + 86400]
            if len(l) < 3: continue
            f = collections.Counter(w for j in l for w in P.get(j, ()))
            fr = lambda w: f[w] / len(l)
            if any(fr(w) < 0.08 for w in G) or any(fr(w) < 0.03 for w in K): continue   # same country, same business
            if any(w.startswith('g:') and fr(w) < 0.03 for w in h - G): continue        # a headline that also names another country
            ov = sum(1 for w in h - G - K - FILLER if not w.startswith(('g:', 'k:')) and fr(w) >= 0.05)
            best.append((len(l), ov, k))
        if not best: continue
        best.sort(reverse=True)
        if len(best) > 1 and best[0][0] < 3 * best[1][0]: continue                    # two plausible organisations: no guess
        out[i] = disp[best[0][2]].most_common(1)[0][0]
    return out

# ---------- what the whole story says about the incident: country of the organisation, date it happened ----------
NAT = {}
for cc, words in {
    'DE': 'germany german deutschland', 'FR': 'france french', 'IT': 'italy italian', 'ES': 'spain spanish', 'PT': 'portugal portuguese',
    'GB': 'uk britain british england english scotland scottish wales welsh', 'IE': 'ireland irish', 'NL': 'netherlands dutch', 'BE': 'belgium belgian',
    'LU': 'luxembourg', 'CH': 'switzerland swiss', 'AT': 'austria austrian', 'PL': 'poland polish', 'CZ': 'czech czechia', 'SK': 'slovakia slovak',
    'HU': 'hungary hungarian', 'RO': 'romania romanian', 'BG': 'bulgaria bulgarian', 'GR': 'greece greek', 'HR': 'croatia croatian', 'SI': 'slovenia slovenian',
    'RS': 'serbia serbian', 'UA': 'ukraine ukrainian', 'RU': 'russia russian', 'TR': 'turkey turkish türkiye', 'SE': 'sweden swedish', 'NO': 'norway norwegian',
    'DK': 'denmark danish', 'FI': 'finland finnish', 'EE': 'estonia estonian', 'LV': 'latvia latvian', 'LT': 'lithuania lithuanian', 'IS': 'iceland icelandic',
    'US': 'u.s. us usa american', 'CA': 'canada canadian', 'MX': 'mexico mexican', 'BR': 'brazil brazilian', 'AR': 'argentina argentine argentinian',
    'CL': 'chile chilean', 'CO': 'colombia colombian', 'PE': 'peru peruvian', 'EC': 'ecuador ecuadorian', 'VE': 'venezuela venezuelan',
    'AU': 'australia australian', 'NZ': 'zealand kiwi', 'JP': 'japan japanese', 'KR': 'korea korean', 'CN': 'china chinese', 'TW': 'taiwan taiwanese',
    'HK': 'hong kong', 'IN': 'india indian', 'PK': 'pakistan pakistani', 'BD': 'bangladesh', 'ID': 'indonesia indonesian', 'MY': 'malaysia malaysian',
    'SG': 'singapore singaporean', 'TH': 'thailand thai', 'VN': 'vietnam vietnamese', 'PH': 'philippines filipino philippine', 'IL': 'israel israeli',
    'AE': 'uae emirati', 'SA': 'saudi', 'EG': 'egypt egyptian', 'MA': 'morocco moroccan', 'DZ': 'algeria algerian', 'TN': 'tunisia tunisian',
    'ZA': 'africa', 'NG': 'nigeria nigerian', 'KE': 'kenya kenyan'}.items():
    for w in words.split(): NAT[w] = cc
NAT_RX = re.compile(r"\b(" + '|'.join(sorted((re.escape(w) for w in NAT if ' ' not in w), key=len, reverse=True)) + r"|hong kong|new zealand|south africa|south korea|saudi arabia)\b", re.I)
NAT2 = {'hong kong': 'HK', 'new zealand': 'NZ', 'south africa': 'ZA', 'south korea': 'KR', 'saudi arabia': 'SA'}
TLD = {'de': 'DE', 'fr': 'FR', 'it': 'IT', 'es': 'ES', 'pt': 'PT', 'uk': 'GB', 'ie': 'IE', 'nl': 'NL', 'be': 'BE', 'lu': 'LU', 'ch': 'CH', 'at': 'AT',
       'pl': 'PL', 'cz': 'CZ', 'se': 'SE', 'no': 'NO', 'dk': 'DK', 'fi': 'FI', 'au': 'AU', 'nz': 'NZ', 'jp': 'JP', 'kr': 'KR', 'in': 'IN', 'br': 'BR',
       'mx': 'MX', 'ar': 'AR', 'cl': 'CL', 'co': 'CO', 'ca': 'CA', 'za': 'ZA', 'sg': 'SG', 'my': 'MY', 'id': 'ID', 'th': 'TH', 'tr': 'TR', 'gr': 'GR',
       'ro': 'RO', 'hu': 'HU', 'ru': 'RU', 'ua': 'UA', 'il': 'IL', 'ae': 'AE', 'tw': 'TW', 'hk': 'HK', 'vn': 'VN', 'ph': 'PH'}
REGULATOR = {'ca_ag', 'wa_ag', 'hibp', 'me_ag', 'hhs', 'vt_ag', 'nh_ag', 'tx_ag', 'oag'}       # where the notice was filed, not where the company is
NOUN = r"(?:company|firm|group|giant|app|maker|manufacturer|producer|retailer|supermarket|chain|brand|bank|insurer|provider|operator|startup|start-up|" \
       r"supplier|distributor|dairy|food|business|corporation|multinational|subsidiary|hospital|university|airline|carrier|platform|service|developer)"
def _nat(text):
    """countries the text gives as the organisation's nationality: "German app", "Australian supermarket giant", "based in Germany" """
    out = collections.Counter()
    for m in re.finditer(r"\b([A-Za-zü]+(?:\s[A-Z][a-z]+)?)\s+(?:[a-z-]+\s+){0,2}" + NOUN + r"\b", text):
        w = m.group(1).lower()
        cc = NAT2.get(w) or NAT.get(w.split()[-1] if ' ' in w else w)
        if cc and w not in ('us',): out[cc] += 1
    for m in re.finditer(r"\b(?:based|headquartered|located)\s+in\s+(?:[A-Z][a-z]+,\s+)?([A-Z][a-z]+(?:\s[A-Z][a-z]+)?)", text):
        w = m.group(1).lower(); cc = NAT2.get(w) or NAT.get(w)
        if cc: out[cc] += 2
    return out
def story_country(m):
    """(ISO country, why) of the organisation, from all the reports of its story; None when the signals disagree or are too weak"""
    v = collections.Counter(); why = {}
    for r in m:
        src = r.get('src') or ''
        if r.get('country') and r['type'] in ('claim', 'attack'):
            v[r['country']] += 3; why.setdefault(r['country'], 'record')
        elif r.get('country') and r['type'] == 'disclosure':
            w = 0.5 if src in REGULATOR else 2                          # an SEC filing gives the business location
            v[r['country']] += w; why.setdefault(r['country'], 'notice')
        dom = (r.get('domain') or '').lower()
        if dom and dom.rsplit('.', 1)[-1] in TLD:
            cc = TLD[dom.rsplit('.', 1)[-1]]; v[cc] += 2; why.setdefault(cc, 'domain')
        vg = re.search(r"\s(" + '|'.join(sorted(NAT, key=len, reverse=True)) + r"|new zealand|south africa)$", (r.get('vic') or '').lower())
        if vg:                                                           # "Aldi Australia": the triage named the national company
            cc = NAT2.get(vg.group(1)) or NAT[vg.group(1)]; v[cc] += 2; why.setdefault(cc, 'name')
        if r['type'] == 'news':
            g = re.search(r"\b(?:on|at|hits?|targets?)\s+[A-Z][\w&'.-]+(?:\s[A-Z][\w&'.-]+){0,2}\s+in\s+([A-Z][a-z]+(?:\s[A-Z][a-z]+)?)\b", r.get('title_en') or r.get('title') or '')
            if g:                                                        # "Cyberattack on Aldi in Australia"
                w = g.group(1).lower(); cc = NAT2.get(w) or NAT.get(w)
                if cc: v[cc] += 1; why.setdefault(cc, 'text')
        if r['type'] == 'news' or r['type'] == 'attack':
            for cc, n in _nat(' '.join(x for x in (r.get('title_en') or r.get('title'), r.get('summary')) if x)).items():
                v[cc] += min(n, 2); why.setdefault(cc, 'text')
    if not v: return None
    (c1, s1), *rest = v.most_common(2) + [(None, 0)]
    s2 = rest[0][1]
    if s1 < 2 or s1 < 1.5 * s2: return None
    return c1, why[c1]

DATE_PATS = [(re.compile(r"Breach date\(s\):\s*(\d{1,2})/(\d{1,2})/(\d{4})"), lambda g: (int(g[2]), int(g[0]), int(g[1])), 'notice'),
             (re.compile(r"Breach date\s+(\d{4})-(\d{2})-(\d{2})"), lambda g: (int(g[0]), int(g[1]), int(g[2])), 'hibp'),     # Have I Been Pwned
             (re.compile(r"Breach known since\s+(\d{4})-(\d{2})-(\d{2})"), lambda g: (int(g[0]), int(g[1]), int(g[2])), 'discovered')]
def story_date(m):
    """(YYYY-MM-DD, why): the breach date given in a regulator notice, else the earliest dated report of the incident"""
    best = None
    for r in m:
        if r['type'] != 'disclosure': continue
        for rx, conv, why in DATE_PATS:
            g = rx.search(r.get('summary') or '')
            if g:
                try: d = dt.date(*conv(g.groups())).isoformat()
                except ValueError: continue
                if not best or d < best[0]: best = (d, why)
    if best: return best
    t = min((r.get('t') or '')[:10] for r in m if r.get('t'))
    typ = min((r for r in m if (r.get('t') or '')[:10] == t), key=lambda r: ('attack', 'claim', 'disclosure', 'news').index(r['type']) if r['type'] in ('attack', 'claim', 'disclosure', 'news') else 9)['type']
    return t, {'attack': 'attack', 'claim': 'claim'}.get(typ, 'reported')
def story_meta(m):
    for r in m:
        for k in ('sc', 'scb', 'so', 'sob'): r.pop(k, None)
    c = story_country(m)
    d = story_date(m) if len(m) > 1 or m[0]['type'] == 'disclosure' else None
    for r in m:
        if c: r['sc'], r['scb'] = c
        if d: r['so'], r['sob'] = d

GAP = 14 * 86400        # press reports naming the same organisation less than 14 days apart form one story
GAP_REC = 30 * 86400    # 30 days when one of the two is an attack record, a leak-site claim or a regulator notice (press often follows weeks later)

def assign(records, now, days=45):
    """set "cid" on recent records that share a story; returns {cid: [records]} for stories of 2+ reports.
    Reports are grouped by the affected organisation (AI triage or victim field), chaining reports less than 14 days
    apart (30 days when an attack record, claim or notice is involved); items the triage classed as cyber news are never grouped."""
    lim = (now - dt.timedelta(days=days)).strftime('%Y-%m-%d')
    X = [r for r in records if r.get('type') in TYPES and (r.get('seen') or r.get('t') or '') >= lim]
    for r in X: r.pop('cid', None)
    X = [r for r in X if not (r.get('type') == 'news' and r.get('nk') in ('n', 'x'))]
    S = [ts(r) for r in X]
    for r in X: r.pop('vo', None)
    R = resolve(X, S)
    for i, r in enumerate(X):
        if i in R: r['vo'] = R[i]
        elif r.get('type') == 'news' and r.get('vic') and descriptor(r['vic']) is not None: r['vo'] = ''
    par = list(range(len(X)))
    def f(i):
        while par[i] != i: par[i] = par[par[i]]; i = par[i]
        return i
    K = [vkeys(r) for r in X]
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
            if S[b] - S[a] <= (GAP_REC if 'news' not in (X[a]['type'], X[b]['type']) or X[a]['type'] != X[b]['type'] else GAP): par[f(a)] = f(b)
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
        story_meta(m)
        if len(m) < 2: continue
        m.sort(key=lambda r: (r.get('t') or '', r['id']))
        cid = m[0]['id']
        for r in m: r['cid'] = cid
        out[cid] = m
    return out
