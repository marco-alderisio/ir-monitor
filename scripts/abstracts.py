"""Incident abstracts: one short English summary per story (an incident reported by several sources).

Model: Microsoft Phi-4-mini-instruct (MIT licence), 4-bit GGUF, run with llama.cpp on the GitHub runner CPU.
Chosen after a benchmark of four small open models on real stories (fewest invented facts).
Only public report text is used (headlines, English translations, source summaries). The prompt forbids facts
that no report states; the page labels the result "Abstract, AI-generated" and lists every source.

An abstract is (re)written when a story first has 2+ reports, and again when it has grown by 2+ reports
(at most every 3 hours). Time budget per collection cycle: IR_ABS_BUDGET seconds (default 300).
Abstracts are kept in $IR_PREV's folder (abstracts.json) and published in the manifest ("stories").
"""
import collections, datetime as dt, json, os, re, sys, time

MODEL_DIR = os.environ.get('IR_LLM', 'llm')
MODEL_NAME = 'Phi-4-mini-instruct'
REPO, PATTERN = 'bartowski/microsoft_Phi-4-mini-instruct-GGUF', 'Q4_K_M'
BUDGET = float(os.environ.get('IR_ABS_BUDGET', '150'))
MIN_REPORTS = 3        # an abstract is worth writing from 3 reports on (2 reports: the digest lists both sources)
ACTIVE_DAYS = 14          # stories with a report in the last 14 days get (or update) an abstract
KEEP_DAYS = 120
SYS = ("You write incident abstracts for a corporate cybersecurity digest. Use ONLY facts stated in the reports below; "
       "never add facts, names, numbers, dates, attribution or impact that no report states, and do not use outside knowledge. "
       "Reports may be in other languages: write in English. The date shown for each report is its publication date, "
       "not necessarily the date of the attack: give an attack date only if a report states it. "
       "Write 2 to 3 sentences, at most 70 words: who was affected, what happened, the impact, and the attacker only if a report names one. "
       "Do not name or list the outlets that reported it. If a report names the group that claimed the attack, name it. "
       "Only name organisations that are victims of THIS incident: a report may list other, unrelated victims; leave them out. "
       "Dates are written as day month year (15 Nov 2026); copy them exactly, never convert or guess them. "
       "If reports disagree, say so briefly. No preamble, no bullet points, no headings.")
VERSION = 4   # bump to rewrite every abstract after a prompt change

def log(*a): print(*a, file=sys.stderr, flush=True)

def model_path():
    if os.path.isdir(MODEL_DIR):
        for f in os.listdir(MODEL_DIR):
            if f.endswith('.gguf'): return os.path.join(MODEL_DIR, f)
    return None

def fetch_model():
    """download the model once (the folder is kept in the Actions cache)"""
    if model_path(): return model_path()
    from huggingface_hub import list_repo_files, hf_hub_download
    f = next(x for x in list_repo_files(REPO) if x.endswith('.gguf') and PATTERN in x)
    os.makedirs(MODEL_DIR, exist_ok=True)
    return hf_hub_download(REPO, f, local_dir=MODEL_DIR)

MON = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']
def fdate(y, m, d):
    try: return f"{int(d)} {MON[int(m) - 1]} {int(y)}"
    except Exception: return None
def plain_dates(text):
    """11/15/2026 and 2026-11-15 -> 15 Nov 2026, so the model cannot misread month and day"""
    text = re.sub(r"\b(\d{4})-(\d{2})-(\d{2})\b", lambda g: fdate(g[1], g[2], g[3]) or g[0], text)
    return re.sub(r"\b(\d{1,2})/(\d{1,2})/(\d{4})\b", lambda g: fdate(g[3], g[1], g[2]) or g[0], text)

def src_line(r, srcname):
    s = (r.get('srcs') or [{}])[0]
    pub = s.get('pub') or srcname.get(s.get('k'), s.get('k', ''))
    who = f" · claimed by {r['actor']}" if r.get('actor') else ''
    kind = {'claim': 'leak-site claim', 'disclosure': 'official breach notice', 'attack': 'curated attack report', 'news': 'press report'}.get(r['type'], r['type'])
    t0 = (r.get('t') or '')[:10]
    L = [f"published {plain_dates(t0)} · {pub} · {kind}{who}"]
    t = r.get('title', '')
    L.append(f"Headline: {t}" + (f"  (English: {r['title_en']})" if r.get('title_en') and r['title_en'] != t else ''))
    if r.get('victim') and r['victim'] != t: L.append(f"Victim: {r['victim']}")
    if r.get('summary'): L.append(f"Summary: {plain_dates(r['summary'][:260])}")
    return '\n'.join(L)

def prompt(members, srcname):
    m = sorted(members, key=lambda r: r.get('t') or '')[:8]
    body = '\n\n'.join(f'[{i}] ' + src_line(r, srcname) for i, r in enumerate(m, 1))
    head = []
    if m and m[0].get('sc'): head.append(f"Country of the affected organisation: {COUNTRY.get(m[0]['sc'], m[0]['sc'])}")
    if m and m[0].get('sob') in ('notice', 'discovered', 'hibp'): head.append({'notice': 'Breach date in the official notice: ', 'hibp': 'Breach date in Have I Been Pwned: ', 'discovered': 'Breach known since (official notice): '}[m[0]['sob']] + plain_dates(m[0]['so']))
    head = ('\n'.join(head) + '\n\n') if head else ''
    return f"{head}{len(m)} reports about one incident:\n\n{body}\n\nWrite the abstract."

SENT = re.compile(r'(?<=[.!?])\s+(?=[A-Z0-9"“])')
NAMING = re.compile(r'\b(reported|published|covered|according to|cited|stated in|carried)\b', re.I)
def clean(text, members, srcname):
    """remove the sentences that only say which outlets reported the incident (the page lists the sources)"""
    pubs = {((r.get('srcs') or [{}])[0].get('pub') or srcname.get((r.get('srcs') or [{}])[0].get('k'), '') or '').lower() for r in members}
    pubs = {p for p in pubs if len(p) >= 3}
    out = []
    for sen in SENT.split(text.strip()):
        # "<outlet> reported (on <date>) that <fact>" -> "<fact>": keep the fact, drop the attribution
        for p in sorted(pubs, key=len, reverse=True):
            m = re.search(r'(?i)(^|,\s*)(on [^,]{3,25},\s*)?' + re.escape(p) + r'\s+(also\s+)?(reported|stated|said|wrote|noted)(\s+on\s+[^,]{3,25}?)?\s+that\s+', sen)
            if m:
                rest = sen[m.end():]
                sen = sen[:m.start()] + (m.group(1) or '') + (rest[:1].upper() + rest[1:] if not m.group(1) else rest)
                break
        low = sen.lower()
        if NAMING.search(sen) and (any(p in low for p in pubs) or re.search(r'\b(multiple|several|various) (sources|outlets|reports)\b', low)): continue
        out.append(sen)
    return ' '.join(out) if out else text

COUNTRY = {'DE': 'Germany', 'FR': 'France', 'IT': 'Italy', 'ES': 'Spain', 'GB': 'United Kingdom', 'US': 'United States', 'AU': 'Australia', 'NZ': 'New Zealand',
           'CA': 'Canada', 'CH': 'Switzerland', 'NL': 'Netherlands', 'BE': 'Belgium', 'JP': 'Japan', 'IN': 'India', 'BR': 'Brazil', 'MX': 'Mexico'}
MONTHS = {m.lower(): i for i, m in enumerate(['january', 'february', 'march', 'april', 'may', 'june', 'july', 'august', 'september', 'october', 'november', 'december'], 1)}
MONTHS.update({k[:3]: v for k, v in list(MONTHS.items())}); MONTHS['sept'] = 9
MRX = r"(jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)"
def dates_in(text):
    """(month, day) pairs written in a text: "15 Nov", "November 15-16", "15/11", "2026-11-15", "11/15/2026" """
    t = text.lower(); out = set()
    for g in re.finditer(r"\b(\d{1,2})(?:st|nd|rd|th)?(?:\s*[-–]\s*(\d{1,2}))?\s+(?:of\s+)?" + MRX + r"\b", t):
        for d in (g[1], g[2]):
            if d: out.add((MONTHS[g[3][:3] if g[3][:4] != 'sept' else 'sept'], int(d)))
    for g in re.finditer(r"\b" + MRX + r"\.?\s+(\d{1,2})(?:st|nd|rd|th)?(?:\s*[-–]\s*(\d{1,2}))?\b", t):
        for d in (g[2], g[3]):
            if d: out.add((MONTHS[g[1][:3] if g[1][:4] != 'sept' else 'sept'], int(d)))
    for g in re.finditer(r"\b\d{4}-(\d{2})-(\d{2})\b", t): out.add((int(g[1]), int(g[2])))
    for g in re.finditer(r"\b(\d{1,2})/(\d{1,2})/\d{4}\b", t): out.add((int(g[1]), int(g[2])))     # US notices: month/day/year
    return out
def strip_date(sen, m, d):
    mo = MON[m - 1][:3]
    D = r"(?:" + mo + r"[a-z]*\.?\s+" + str(d) + r"(?:st|nd|rd|th)?(?:\s*[-–]\s*\d{1,2})?|" + str(d) + r"(?:st|nd|rd|th)?(?:\s*[-–]\s*\d{1,2})?\s+(?:of\s+)?" + mo + r"[a-z]*)(?:,?\s+\d{4})?"
    s0 = sen
    sen = re.sub(r"^(?:On|By|Since|As of)\s+" + D + r",?\s+", '', sen, flags=re.I)                     # "On 8 Dec 2026, X did" -> "X did"
    sen = re.sub(r",?\s+(?:on|by|since|as of)\s+" + D + r"(?=[\s,.;])", '', sen, flags=re.I)         # "X did on 8 Dec 2026." -> "X did."
    sen = re.sub(r",?\s+between\s+" + D + r"\s+and\s+[\w\s,]{1,25}?\d{4}", '', sen, flags=re.I)
    if sen != s0 and sen[:1].islower(): sen = sen[:1].upper() + sen[1:]
    return sen
REPORTING = re.compile(r"\b(report(?:ed|s)?|confirm(?:ed|s)?|disclos(?:ed|es)|announc(?:ed|es)|claim(?:ed|s)?|reveal(?:ed|s)|publish(?:ed)?|post(?:ed)?|list(?:ed)?|filed|notif(?:ied|ies)|said|stated|admit(?:ted|s)|warn(?:ed|s))\b", re.I)
PHRASE = re.compile(r"\b[A-Z][\w&'’.-]*(?:\s+(?:of|and|&|de|du)?\s*[A-Z][\w&'’.-]*)*")
COMMONW = {w.lower() for w in """The A An In On At By For With From Its It This That These Those They He She We After Before During Over Under While Although However
Data Users Customers Company Group App Attack Attackers Hackers Breach Incident Notice Officials Authorities Police Government Ministry Department
Internet Email Monday Tuesday Wednesday Thursday Friday Saturday Sunday AI IT OT CEO CFO CTO CISO US UK EU USA GDPR Attorney General State Federal
National Court ID No Some Several Both All Other Following Further Meanwhile Also Additionally Initially Later Despite Simultaneously There Reports
Cybercriminals Threat Actors MFA AWS VPN SSO API SQL HR IP DDoS PII SEC FBI CISA NCSC ANSSI BSI""".split()}
ROUNDUP = re.compile(r"(,[^,]+,)|(,\s*[^,]+\s+(and|et|y|und|e)\s+)", re.I)
def fact_check(text, members):
    try:
        import stories; COUNTRY_NAMES.update(stories.NAT)
    except Exception: pass
    """drop the sentences an abstract cannot support:
    - a date that no report writes (a report's own date counts only in a sentence about reporting, confirming, claiming…);
    - an organisation named by no report, or only by a round-up headline that lists several unrelated victims"""
    rows = []
    for r in members:
        t = ' '.join(x for x in (r.get('title'), r.get('title_en'), r.get('summary'), r.get('victim'), r.get('vic'), r.get('actor')) if x)
        rup = r['type'] == 'news' and bool(ROUNDUP.search(r.get('title_en') or r.get('title') or ''))
        rows.append((rup, t.lower()))
    stated = set().union(*(dates_in(r.get('summary') or '') | dates_in(r.get('title_en') or r.get('title') or '') for r in members)) if members else set()
    official = members[0].get('so') if members and members[0].get('sob') in ('notice', 'discovered', 'hibp') else None
    if official: stated.add((int(official[5:7]), int(official[8:10])))
    own = {(int(r['t'][5:7]), int(r['t'][8:10])) for r in members if (r.get('t') or '')[:10].count('-') == 2}
    first = min((r['t'][:10] for r in members if r.get('t')), default='')
    if first and not official: stated.add((int(first[5:7]), int(first[8:10])))     # the first report of the incident
    victim = ' '.join(x for r in members for x in (r.get('vic'), r.get('vo'), r.get('victim'), r.get('actor')) if x).lower()
    out, dropped = [], []
    for sen in SENT.split(text.strip()):
        bad = []
        w = re.findall(r"[\w'’-]+", sen.lower())
        pairs = collections.Counter(zip(w, w[1:]))
        if len(w) > 50 or (pairs and pairs.most_common(1)[0][1] >= 3) or not re.search(r"[.!?]['\")”]?$", sen.strip()):
            dropped.append((sen, ['repetitive, overlong or unfinished'])); continue      # the model looped or was cut off
        for m, d in dates_in(sen):
            if (m, d) in stated: continue
            # a report's own date is accepted only where the sentence says that something was reported, confirmed, claimed… on that day
            near = any(REPORTING.search(sen[max(0, g.start() - 60):g.start()]) and not re.search(r"\b(discover|detect|occur|happen|start|began|identif)\w*\W+(\w+\W+){0,2}$", sen[max(0, g.start() - 30):g.start()], re.I)
                       for g in re.finditer(r"\b" + MON[m - 1][:3] + r"\w*\.?\s+" + str(d) + r"\b|\b" + str(d) + r"(?:st|nd|rd|th)?\s+(?:of\s+)?" + MON[m - 1][:3], sen, re.I))
            if not (near and (m, d) in own): bad.append((m, d))
        if bad:                       # take the unsupported dates out of the sentence; keep the fact
            for m, d in bad: sen = strip_date(sen, m, d)
            dangling = re.search(r"\b(occurred|discovered|detected|happened|took place|began|started|identified)\s*(?:[,.;]|and\b)", sen)
            bad = [f"{MON[m - 1]} {d}" for m, d in dates_in(sen) if (m, d) in set(bad)] + (['date'] if dangling else [])
        first_word = (sen.split() or [''])[0]
        for ph in PHRASE.findall(sen):
            toks = [re.sub(r"(['’]s)$", '', w).strip(".'’") for w in ph.split()]
            if sen.startswith(ph) and len(toks) == 1 and not re.search(r"[A-Z].*[A-Z]", toks[0]): continue      # an ordinary first word
            toks = [w for w in toks if len(w) >= 3 and w.lower() not in COMMONW and w.lower() not in MONTHS and '-' not in w and w.lower() not in COUNTRY_NAMES]
            if not toks or any(w.lower() in victim for w in toks): continue
            hits = [(rup, w) for w in toks for rup, low in rows if re.search(r"\b" + re.escape(w.lower()) + r"\b", low)]
            if not hits or all(rup for rup, _ in hits): bad.append(ph)
        (dropped if bad else out).append((sen, bad))
    return ' '.join(x for x, _ in out), [b for _, b in dropped]
COUNTRY_NAMES = {v.lower() for v in COUNTRY.values()} | {'europe', 'european', 'europe’s', 'asia', 'africa', 'america', 'south', 'north', 'korea', 'ireland', 'irish', 'portugal', 'canada', 'uk', 'u.s.', 'german', 'french', 'italian', 'spanish', 'british', 'american', 'australian', 'swiss', 'dutch', 'belgian', 'canadian', 'japanese', 'indian'}

def run(stories, prev_path, now, srcname):
    """stories: {cid: [records]} → returns {cid: {a, n, at, m}} for the manifest"""
    store_f = os.path.join(os.path.dirname(prev_path) or '.', 'abstracts.json')
    try: store = json.load(open(store_f))
    except Exception: store = {}
    now_s = now.strftime('%Y-%m-%dT%H:%M:%SZ')
    act = (now - dt.timedelta(days=ACTIVE_DAYS)).strftime('%Y-%m-%d')
    todo = []
    for cid, m in stories.items():
        last = max((r.get('seen') or r.get('t') or '') for r in m)
        old = store.get(cid)
        if last < act or len(m) < MIN_REPORTS: continue
        if old and old.get('v') == VERSION and (len(m) < old['n'] + 2 or old.get('at', '') > (now - dt.timedelta(hours=3)).strftime('%Y-%m-%dT%H:%M:%SZ')): continue
        todo.append((0 if not old else 1, -len(m), last, cid, m))
    todo.sort(key=lambda x: (x[0], x[1]))     # new stories first, the most covered first
    info = {'ok': True, 'stories': len(stories), 'pending': len(todo), 'written': 0}
    if todo:
        t0 = time.time()
        try:
            from llama_cpp import Llama
            path = fetch_model()
            llm = Llama(model_path=path, n_ctx=2048, n_threads=os.cpu_count() or 4, verbose=False)
        except Exception as e:
            log(f'abstracts: model unavailable: {e}'); info.update(ok=False, error=f'{type(e).__name__}: {str(e)[:160]}'); todo = []
        for _, _, _, cid, m in todo:
            if time.time() - t0 > BUDGET: break
            try:
                r = llm.create_chat_completion(messages=[{'role': 'system', 'content': SYS}, {'role': 'user', 'content': prompt(m, srcname)}],
                                               temperature=0.1, max_tokens=160)
                a = r['choices'][0]['message']['content'].strip()
                if a: store[cid] = {'a': a, 'n': len(m), 'at': now_s, 'm': MODEL_NAME, 'v': VERSION}; info['written'] += 1
            except Exception as e:
                log(f'abstracts: {cid}: {e}')
        info['seconds'] = round(time.time() - t0, 1)
    for cid, v in store.items():          # applied to every abstract, old ones included
        if cid in stories:
            a, bad = fact_check(clean(v['a'], stories[cid], srcname), stories[cid])
            if bad: log(f'abstracts: {cid}: removed unsupported {bad}')
            if a: v['a'] = a
            else: v['a'] = ''; v['x'] = 'no supported sentence'      # the digest then lists the sources without an abstract
    keep = (now - dt.timedelta(days=KEEP_DAYS)).strftime('%Y-%m-%d')
    store = {k: v for k, v in store.items() if v.get('at', '') >= keep}
    try:
        os.makedirs(os.path.dirname(store_f) or '.', exist_ok=True); json.dump(store, open(store_f, 'w'), ensure_ascii=False)
    except Exception as e: log(f'abstracts: cannot save: {e}')
    log(f"abstracts: {info['written']} written, {len(todo)} pending, {len(stories)} stories")
    return store, info
