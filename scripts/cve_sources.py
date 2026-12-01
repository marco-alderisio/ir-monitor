"""CVE Radar — Phase 2 sources: the same vulnerability seen by several publishers, and early exploitation signals.

  * Advisories (item 4): CERT-FR avis and alertes (French), BSI CERT-Bund WID (German, CSAF), JPCERT/JVN (Japanese).
    Each advisory is linked to the CVE IDs it lists, so one CVE shows vendor, CISA, CERT-FR, BSI, JVN and KEV together.
  * Translation (item 6): non-English advisory titles get an English version, translated on the runner with
    Qwen3-4B-Instruct (llama.cpp, offline). Marked as machine-translated in the page.
  * Exploitation signals (item 7): headlines collected by Cyber Incident Radar (this repository, branch "data") that
    report exploitation, matched to CVEs by CVE ID (strong) or by product name (possible). A signal is shown next to KEV,
    never instead of it, and never changes a score.

Only public feeds are read. Output: $CVE_AI_OUT/cve-sources.json. State: $CVE_AI_CACHE/sources/.
"""
import datetime as dt, html, json, os, re, sys, time, urllib.request
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor

RAW = 'https://raw.githubusercontent.com'
CERTFR = ['https://www.cert.ssi.gouv.fr/avis/feed/', 'https://www.cert.ssi.gouv.fr/alerte/feed/']
BSI_ROLIE = 'https://wid.cert-bund.de/.well-known/csaf/white/bsi-wid-white.json'
JVN = 'https://jvn.jp/rss/jvn.rdf'
CVE_RE = re.compile(r'CVE-\d{4}-\d{4,7}')
UA = {'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) cve-radar-sources/1.0'}
DAYS = int(os.environ.get('CVE_SRC_DAYS', '45'))
TR_BUDGET = float(os.environ.get('CVE_SRC_TR_BUDGET', '240'))
EXPLOITED = re.compile(r"\b(exploited|exploitation (?:detected|observed|in the wild|attempts?)|in the wild|actively exploit\w*|under (?:active )?attack|"
                       r"zero[- ]day|0-day|exploit\w* in attacks|hackers? exploit\w*|attackers? exploit\w*|exploité\w*|ausgenutzt|aktiv ausgenutzt|"
                       r"sfruttat\w*|explotad\w*|explorad\w*)\b", re.I)
POC = re.compile(r'\b(poc|proof[- ]of[- ]concept|exploit (?:code|released|published|available)|public exploit)\b', re.I)


def log(*a): print(*a, file=sys.stderr, flush=True)


def get(url, timeout=40, tries=2):
    for i in range(tries):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=timeout) as r: return r.read()
        except Exception as e:
            if getattr(e, 'code', None) == 404 or i == tries - 1: raise
            time.sleep(2)


def rss_items(raw):
    root = ET.fromstring(raw); out = []
    for it in root.iter():
        if it.tag.split('}')[-1] != 'item': continue
        f = {c.tag.split('}')[-1]: (c.text or '').strip() for c in it}
        out.append({'title': html.unescape(f.get('title', '')), 'link': f.get('link', ''), 'date': f.get('pubDate') or f.get('date', ''),
                    'desc': re.sub(r'<[^>]+>', ' ', html.unescape(f.get('description', '')))[:600]})
    return out


def iso(d):
    for fmt in ('%a, %d %b %Y %H:%M:%S %z', '%a, %d %b %Y %H:%M:%S %Z'):
        try: return dt.datetime.strptime(d, fmt).strftime('%Y-%m-%d')
        except Exception: pass
    return (d or '')[:10]


def page_cves(url, cache, key):
    p = f'{cache}/{key}.json'
    if os.path.exists(p): return json.load(open(p))
    try: txt = get(url).decode('utf-8', 'replace')
    except Exception: return None
    cves = sorted(set(CVE_RE.findall(txt)))
    json.dump(cves, open(p, 'w'))
    return cves


# ---------------------------------------------------------------- publishers
def certfr(cache, since):
    out = []
    for feed in CERTFR:
        try: items = rss_items(get(feed))
        except Exception as e: log('CERT-FR feed failed', feed, e); continue
        kind = 'alerte' if 'alerte' in feed else 'avis'
        for it in items:
            d = iso(it['date'])
            if d < since: continue
            aid = it['link'].rstrip('/').split('/')[-1]
            out.append({'src': 'CERT-FR', 'id': aid, 'title': it['title'], 'lang': 'fr', 'url': it['link'], 'date': d, 'kind': kind})
    with ThreadPoolExecutor(6) as ex:
        for a, c in zip(out, ex.map(lambda a: page_cves(a['url'], cache, 'certfr_' + a['id']), out)): a['cves'] = c or []
    return out


def bsi(cache, since):
    out = []
    try: feed = json.loads(get(BSI_ROLIE, 60))
    except Exception as e: log('BSI feed failed', e); return out
    entries = (feed.get('feed') or {}).get('entry') or []
    entries = [e for e in entries if (e.get('updated') or '')[:10] >= since]
    entries.sort(key=lambda e: e.get('updated', ''), reverse=True)

    def one(e):
        href = next((l.get('href') for l in e.get('link', []) if l.get('rel') == 'self'), '') or (e.get('content') or {}).get('src', '')
        if not href: return None
        key = 'bsi_' + re.sub(r'[^\w.-]', '_', href.split('/')[-1]) + '_' + (e.get('updated') or '')[:19].replace(':', '')
        p = f'{cache}/{key}.json'
        if os.path.exists(p): return json.load(open(p))
        try: d = json.loads(get(href, 60))
        except Exception: return None
        doc = d.get('document', {}); tr = doc.get('tracking', {})
        o = {'src': 'BSI', 'id': tr.get('id', ''), 'title': doc.get('title', ''), 'lang': (doc.get('lang') or 'de')[:2], 'date': (tr.get('current_release_date') or '')[:10],
             'url': f"https://wid.cert-bund.de/portal/wid/securityadvisory?name={tr.get('id', '')}",
             'cves': sorted({v['cve'] for v in d.get('vulnerabilities', []) if v.get('cve')})}
        json.dump(o, open(p, 'w')); return o
    with ThreadPoolExecutor(6) as ex:
        out = [o for o in ex.map(one, entries[:400]) if o]
    return out


def jvn(cache, since):
    out = []
    try: items = rss_items(get(JVN))
    except Exception as e: log('JVN feed failed', e); return out
    for it in items:
        d = (it['date'] or '')[:10]
        if d and d < since: continue
        aid = it['link'].rstrip('/').split('/')[-1]
        out.append({'src': 'JPCERT/JVN', 'id': aid, 'title': it['title'], 'lang': 'ja', 'url': it['link'], 'date': d})
    with ThreadPoolExecutor(6) as ex:
        for a, c in zip(out, ex.map(lambda a: page_cves(a['url'], cache, 'jvn_' + a['id']), out)): a['cves'] = c or []
    return out


# ---------------------------------------------------------------- translation (item 6)
class TitleTranslator:
    SYS = ("Translate this security advisory title into English. Keep product names, versions and numbers exactly; "
           "do not add or explain anything. Reply with the English title only.")

    def __init__(self, cache):
        self.p = f'{cache}/translations.json'
        self.done = json.load(open(self.p)) if os.path.exists(self.p) else {}
        self.llm = None; self.t0 = time.time(); self.model = 'Qwen3-4B-Instruct-2507'
        try:
            sys.path.insert(0, os.path.dirname(__file__)); import cve_ai
            path = cve_ai.model_path('qwen')
            if path:
                from llama_cpp import Llama
                self.llm = Llama(model_path=path, n_ctx=1024, n_threads=os.cpu_count(), seed=0, verbose=False)
        except Exception as e:
            log('translator unavailable:', e)

    def __call__(self, title):
        if title in self.done: return self.done[title]
        if not self.llm or time.time() - self.t0 > TR_BUDGET: return ''
        try:
            r = self.llm.create_chat_completion(messages=[{'role': 'system', 'content': self.SYS}, {'role': 'user', 'content': title}], temperature=0, max_tokens=120)
            out = (r['choices'][0]['message']['content'] or '').strip().split('\n')[0].strip().strip('"“”')
        except Exception:
            out = ''
        if out and len(out) < 3 * len(title) + 60: self.done[title] = out
        return self.done.get(title, '')

    def save(self): json.dump(self.done, open(self.p, 'w'))


# ---------------------------------------------------------------- exploitation signals (item 7)
def ir_records(repo, months=2):
    try:
        man = json.loads(get(f'{RAW}/{repo}/data/manifest.json', 60))
    except Exception as e:
        log('incident data unavailable', e); return []
    out = []
    for c in sorted(man.get('chunks', []), key=lambda c: c['id'], reverse=True)[:months]:
        try: out += json.loads(get(f"{RAW}/{repo}/data/{c['file']}", 90))
        except Exception: pass
    return out


def signals(records, products, since):
    """records: Cyber Incident Radar items; products: {CVE: [product names]} from the enrichment (verbatim from sources)"""
    sig = {}
    # product index for "possible" matches: product names of 5+ characters, matched as whole words
    pidx = []
    for cid, names in products.items():
        for n in names:
            n = n.strip()
            if len(n) >= 5 and not re.fullmatch(r'[\d. ]+', n): pidx.append((re.compile(r'(?<![\w-])' + re.escape(n) + r'(?![\w-])', re.I), cid))
    for r in records:
        t = (r.get('t') or '')[:10]
        if t < since or r.get('type') not in ('news', 'advisory', 'attack'): continue
        text = ' '.join(x for x in (r.get('title'), r.get('title_en'), r.get('summary')) if x)
        exp, poc = bool(EXPLOITED.search(text)), bool(POC.search(text))
        if not (exp or poc): continue
        kind = 'exploited' if exp else 'poc'
        outlet = ((r.get('srcs') or [{}])[0].get('k') or '')
        entry = {'kind': kind, 'date': t, 'title': r.get('title_en') or r.get('title', ''), 'url': r.get('url', ''), 'outlet': outlet}
        ids = sorted(set(CVE_RE.findall(text)))
        for cid in ids:
            sig.setdefault(cid, []).append({**entry, 'match': 'cve'})
        if not ids and kind == 'exploited':
            hits = {cid for rx, cid in pidx if rx.search(text)}
            if 0 < len(hits) <= 3:                          # a product named in many CVEs is too vague to link
                for cid in hits: sig.setdefault(cid, []).append({**entry, 'match': 'product'})
    for cid in sig:
        seen, uniq = set(), []
        for e in sorted(sig[cid], key=lambda e: (e['match'] != 'cve', e['date']), reverse=False):
            k = (e['url'] or e['title'])
            if k not in seen: seen.add(k); uniq.append(e)
        sig[cid] = uniq[:6]
    return sig


def run(products=None):
    cache = os.path.join(os.environ.get('CVE_AI_CACHE', 'cache-cve-ai'), 'sources'); outdir = os.environ.get('CVE_AI_OUT', 'out-cve-ai')
    os.makedirs(cache, exist_ok=True); os.makedirs(outdir, exist_ok=True)
    since = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=DAYS)).strftime('%Y-%m-%d')
    t0 = time.time()
    advs = certfr(cache, since) + bsi(cache, since) + jvn(cache, since)
    tr = TitleTranslator(cache)
    for a in sorted(advs, key=lambda a: a['date'], reverse=True):
        if a.get('cves') and a['lang'] != 'en': a['title_en'] = tr(a['title'])
    tr.save()
    by = {}
    for a in advs:
        for c in a.get('cves', []):
            by.setdefault(c, []).append([a['src'], a['id'], a['title'], a.get('title_en', ''), a['url'], a['date'], a['lang']])
    if products is None:
        try: products = {k: v.get('prod', []) for k, v in json.load(open(f'{outdir}/cve-ai.json'))['items'].items()}
        except Exception: products = {}
    sig = signals(ir_records(os.environ.get('GITHUB_REPOSITORY', 'marco-alderisio/ir-monitor')), products, since)
    pub = {'v': 1, 'generated': dt.datetime.now(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'), 'translator': tr.model,
           'counts': {s: sum(1 for a in advs if a['src'] == s) for s in ('CERT-FR', 'BSI', 'JPCERT/JVN')},
           'adv': by, 'sig': sig}
    json.dump(pub, open(f'{outdir}/cve-sources.json', 'w'), separators=(',', ':'), ensure_ascii=False)
    log(f"sources: {pub['counts']}, {len(by)} CVEs with national advisories, {len(sig)} CVEs with exploitation signals, "
        f"{sum(1 for a in advs if a.get('title_en'))} titles translated, {time.time() - t0:.0f}s")


if __name__ == '__main__':
    run()
