"""Incident abstracts: one short English summary per story (an incident reported by several sources).

Model: Microsoft Phi-4-mini-instruct (MIT licence), 4-bit GGUF, run with llama.cpp on the GitHub runner CPU.
Chosen after a benchmark of four small open models on real stories (fewest invented facts).
Only public report text is used (headlines, English translations, source summaries). The prompt forbids facts
that no report states; the page labels the result "Abstract, AI-generated" and lists every source.

An abstract is (re)written when a story first has 2+ reports, and again when it has grown by 2+ reports
(at most every 3 hours). Time budget per collection cycle: IR_ABS_BUDGET seconds (default 300).
Abstracts are kept in $IR_PREV's folder (abstracts.json) and published in the manifest ("stories").
"""
import datetime as dt, json, os, re, sys, time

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
       "Do not name or list the outlets that reported it. If a report names the group that claimed the attack, name it; the date of the first claim or report is the earliest date shown. If reports disagree, say so briefly. No preamble, no bullet points, no headings.")
VERSION = 3   # bump to rewrite every abstract after a prompt change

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

def src_line(r, srcname):
    s = (r.get('srcs') or [{}])[0]
    pub = s.get('pub') or srcname.get(s.get('k'), s.get('k', ''))
    who = f" · claimed by {r['actor']}" if r.get('actor') else ''
    kind = {'claim': 'leak-site claim', 'disclosure': 'official breach notice', 'attack': 'curated attack report', 'news': 'press report'}.get(r['type'], r['type'])
    L = [f"{(r.get('t') or '')[:10]} · {pub} · {kind}{who}"]
    t = r.get('title', '')
    L.append(f"Headline: {t}" + (f"  (English: {r['title_en']})" if r.get('title_en') and r['title_en'] != t else ''))
    if r.get('victim') and r['victim'] != t: L.append(f"Victim: {r['victim']}")
    if r.get('summary'): L.append(f"Summary: {r['summary'][:260]}")
    return '\n'.join(L)

def prompt(members, srcname):
    m = sorted(members, key=lambda r: r.get('t') or '')[:8]
    body = '\n\n'.join(f'[{i}] ' + src_line(r, srcname) for i, r in enumerate(m, 1))
    return f"{len(m)} reports about one incident:\n\n{body}\n\nWrite the abstract."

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
        if cid in stories: v['a'] = clean(v['a'], stories[cid], srcname)
    keep = (now - dt.timedelta(days=KEEP_DAYS)).strftime('%Y-%m-%d')
    store = {k: v for k, v in store.items() if v.get('at', '') >= keep}
    try:
        os.makedirs(os.path.dirname(store_f) or '.', exist_ok=True); json.dump(store, open(store_f, 'w'), ensure_ascii=False)
    except Exception as e: log(f'abstracts: cannot save: {e}')
    log(f"abstracts: {info['written']} written, {len(todo)} pending, {len(stories)} stories")
    return store, info
