"""CVE Radar — AI enrichment (Phase 1): asset-type tagging, IT/OT classification, fields from advisory text.

Runs on the GitHub Actions runner CPU with llama.cpp (llama-cpp-python), offline, temperature 0, output forced
to a fixed JSON schema (grammar-constrained). Only PUBLIC data is read: CVE Program records (cvelistV5),
CISA ICS advisories (CSAF), CISA KEV. No internal or Lactalis data ever reaches the runner.

Guardrails (do not relax):
  * The model extracts and classifies. It never scores: CVSS, EPSS and KEV status are not produced here.
  * Every extracted product name, version string and workaround quote is checked against the source text and
    DROPPED unless it appears there word for word (whitespace-normalised, case-sensitive).
  * Every record carries the model name, the extraction time and the source links; the page shows "AI-extracted".

Output: $CVE_AI_OUT/cve-ai.json  {"v":1,"models":{key:name},"generated":iso,"n":count,"items":{CVE:{...}}}
State : $CVE_AI_CACHE/ (input hashes, CSAF cache), carried between runs in the Actions cache.
"""
import csv, hashlib, io, json, os, re, sys, time, datetime as dt, urllib.request
from concurrent.futures import ThreadPoolExecutor

RAW = "https://raw.githubusercontent.com"
DELTA = f"{RAW}/CVEProject/cvelistV5/main/cves/deltaLog.json"
KEV = f"{RAW}/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
CSAF_BASE = f"{RAW}/cisagov/CSAF/develop/csaf_files/OT/white/"
SCHEMA_VERSION = 1

# ---------------------------------------------------------------- models (benchmark chooses per task)
MODELS = {
    'qwen': {'name': 'Qwen3-4B-Instruct-2507 (Q4_K_M)', 'repo': 'unsloth/Qwen3-4B-Instruct-2507-GGUF', 'pattern': 'Q4_K_M', 'dir_env': 'IR_LLM_TR', 'dir': 'llm-tr'},
    'phi':  {'name': 'Phi-4-mini-instruct (Q4_K_M)', 'repo': 'bartowski/microsoft_Phi-4-mini-instruct-GGUF', 'pattern': 'Q4_K_M', 'dir_env': 'IR_LLM', 'dir': 'llm'},
}

# ---------------------------------------------------------------- taxonomy (same ids as the page)
IT_PLATFORMS = {
    'windows': 'Windows', 'macos': 'macOS', 'linux': 'Linux', 'esxi': 'ESXi (VMware hypervisor)',
    'net': 'Network Devices (routers, switches, firewalls, VPN appliances)', 'containers': 'Containers (Docker, Kubernetes)',
    'iaas': 'IaaS (cloud infrastructure)', 'saas': 'SaaS (cloud applications)', 'office': 'Office Suite',
    'idp': 'Identity Provider (Entra ID, Okta, AD FS)', 'android': 'Android', 'ios': 'iOS / iPadOS',
}
ICS_ASSETS = {
    'A0003': 'Programmable Logic Controller (PLC)', 'A0017': 'Distributed Control System (DCS) controller',
    'A0018': 'Programmable Automation Controller (PAC)', 'A0010': 'Safety Controller (SIS)',
    'A0002': 'Human-Machine Interface (HMI, operator panel)', 'A0001': 'Workstation (engineering workstation / engineering or configuration software)',
    'A0006': 'Data Historian', 'A0007': 'Control Server (SCADA server, MES, building management server)',
    'A0008': 'Application Server (license, update, reporting, asset-management servers in OT)',
    'A0009': 'Data Gateway (OPC server, protocol converter, serial device server, industrial edge)',
    'A0011': 'VPN Server (industrial remote access gateway)', 'A0012': 'Jump Host (remote access / bastion)',
    'A0013': 'Field I/O (I/O modules, drives, sensors, transmitters, servo/motion)', 'A0004': 'Remote Terminal Unit (RTU)',
    'A0005': 'Intelligent Electronic Device (IED, protection relay)', 'A0014': 'Router (industrial router, cellular gateway)',
    'A0015': 'Switch (industrial Ethernet switch)', 'A0016': 'Firewall (industrial firewall)',
}
TRI = ['yes', 'no', 'unknown']
SCHEMA = {
    'type': 'object',
    'properties': {
        'environment': {'type': 'string', 'enum': ['IT', 'OT', 'both']},
        'it_platforms': {'type': 'array', 'items': {'type': 'string', 'enum': list(IT_PLATFORMS)}, 'maxItems': 4},
        'ics_assets': {'type': 'array', 'items': {'type': 'string', 'enum': list(ICS_ASSETS)}, 'maxItems': 4},
        'affected_products': {'type': 'array', 'items': {'type': 'string'}, 'maxItems': 5},
        'affected_versions': {'type': 'array', 'items': {'type': 'string'}, 'maxItems': 5},
        'fixed_versions': {'type': 'array', 'items': {'type': 'string'}, 'maxItems': 5},
        'patch_available': {'type': 'string', 'enum': TRI},
        'workaround_available': {'type': 'string', 'enum': TRI},
        'workaround_quote': {'type': 'string'},
        'attack_vector': {'type': 'string', 'enum': ['network', 'adjacent', 'local', 'physical', 'unknown']},
        'authentication_required': {'type': 'string', 'enum': TRI},
    },
    'required': ['environment', 'it_platforms', 'ics_assets', 'affected_products', 'affected_versions', 'fixed_versions',
                 'patch_available', 'workaround_available', 'workaround_quote', 'attack_vector', 'authentication_required'],
}

SYSTEM = f"""You extract facts about one software vulnerability for a corporate vulnerability-management tool.
Use ONLY the SOURCE TEXT. Do not use outside knowledge about the product, except to classify the product family.
Never invent products, versions, fixes or workarounds. Never give a severity, score or exploitation status.
Answer with one JSON object that follows the schema.

environment — what the affected technology is:
- "OT": monitors or controls a physical process, machine or facility: PLC, DCS, safety, HMI, SCADA, historian,
  engineering/configuration software for automation, industrial networking and industrial remote access,
  building and facility automation, drives, field devices, industrial IoT gateways.
- "IT": information processing for the business: enterprise and end-user software, browsers, databases,
  middleware, DevOps and cloud services, web applications and plugins, mobile apps, consumer devices and printers.
- "both": general-purpose technology deployed by design in plant networks as well as corporate ones: operating
  systems and core components (Windows, Linux, OpenSSL), virtualization, network and security appliances
  (routers, switches, firewalls, VPN) that are not industrial-specific, remote-access / IT-management / security
  agents, backup and storage, hardware, firmware and drivers. Also "both" for an IT component that the source
  says is embedded in an industrial product.
Judge by the PRODUCT, not by the vendor: an industrial vendor's office software is IT; an IT vendor's
industrial gateway is OT.

it_platforms — MITRE ATT&CK Enterprise platforms the product runs on or is (only when environment is IT or both):
{json.dumps(IT_PLATFORMS)}
ics_assets — MITRE ATT&CK for ICS asset types the product is (only when environment is OT or both):
{json.dumps(ICS_ASSETS)}
Give the most specific types first; empty list when none applies.

affected_products — product names exactly as written in the source text.
affected_versions — affected version strings copied exactly as written (e.g. "V3.0.1", "before 2.4.1", "< 10.8.1.1").
fixed_versions — versions that fix the issue, copied exactly as written; empty when none is stated.
patch_available — "yes" if the source says a fix, update, patch or fixed version exists; "no" if it says no fix is
  available or planned; otherwise "unknown".
workaround_available / workaround_quote — "yes" plus ONE sentence copied word for word from the source text that
  describes a workaround or mitigation other than updating; "no" if the source says none exists; otherwise
  "unknown" and an empty quote.
attack_vector — how the attacker reaches the product, from the text: "network" (remote, over the network or
  internet), "adjacent" (same local network segment, Bluetooth, Wi-Fi), "local" (local access, logged-in user,
  opening a file), "physical" (physical access), else "unknown".
authentication_required — "no" for unauthenticated attackers, "yes" when the attacker must be authenticated or
  hold privileges or credentials, otherwise "unknown"."""


def log(*a):
    print(*a, file=sys.stderr, flush=True)


def get(url, timeout=60, tries=3):
    for i in range(tries):
        try:
            req = urllib.request.Request(url, headers={'User-Agent': 'cve-radar-ai'})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.read()
        except Exception as e:
            if getattr(e, 'code', None) == 404 or i == tries - 1:
                raise
            time.sleep(1.5 * (i + 1))


def cve_url(cid):
    y, n = cid.split('-')[1], cid.split('-')[2]
    return f"{RAW}/CVEProject/cvelistV5/main/cves/{y}/{n[:-3]}xxx/{cid}.json"


# ---------------------------------------------------------------- source text
def _versions(a):
    out = []
    for v in (a.get('versions') or [])[:8]:
        if v.get('versionType') == 'git' or re.fullmatch(r'[0-9a-f]{12,40}', str(v.get('version', ''))): continue
        st = v.get('status', '')
        lt, le = v.get('lessThan'), v.get('lessThanOrEqual')
        s = f"version {v.get('version')}"
        if lt: s += f" less than {lt}"
        if le: s += f" up to and including {le}"
        out.append(f"{s} ({st})")
    if a.get('defaultStatus'): out.append(f"default status: {a['defaultStatus']}")
    return '; '.join(out)


def source_from_cve(rec, csaf_items=()):
    """Plain text the model sees. Returns (text, links)."""
    md = rec.get('cveMetadata', {}); cid = md.get('cveId', '')
    cna = rec.get('containers', {}).get('cna', {}); adps = rec.get('containers', {}).get('adp', [])
    L = [f"CVE: {cid}", f"Published: {(md.get('datePublished') or '')[:10]}"]
    if cna.get('title'): L.append(f"Title: {cna['title']}")
    for d in cna.get('descriptions', []):
        if d.get('lang', '').startswith('en'): L.append(f"Description: {d.get('value', '').strip()[:2500]}"); break
    for a in (cna.get('affected') or [])[:5]:
        line = f"Affected (CVE record): vendor: {a.get('vendor', '')}; product: {a.get('product', '')}"
        if a.get('platforms'): line += f"; platforms: {', '.join(map(str, a['platforms'][:6]))}"
        vs = _versions(a)
        if vs: line += f"; {vs}"
        L.append(line)
    for adp in adps:
        for a in (adp.get('affected') or [])[:4]:
            cp = ', '.join((a.get('cpes') or [])[:3])
            if cp: L.append(f"Affected (CPE, {adp.get('providerMetadata', {}).get('shortName', 'ADP')}): {cp}")
    for s in (cna.get('solutions') or [])[:2]:
        if s.get('value'): L.append(f"Solution: {s['value'].strip()[:600]}")
    for s in (cna.get('workarounds') or [])[:2]:
        if s.get('value'): L.append(f"Workaround: {s['value'].strip()[:600]}")
    tags = []
    for r in (cna.get('references') or [])[:12]:
        t = [x for x in (r.get('tags') or []) if x in ('patch', 'vendor-advisory', 'mitigation', 'release-notes')]
        if t: tags.append(f"{r.get('url', '')} [{', '.join(t)}]")
    if tags: L.append('References tagged: ' + ' ; '.join(tags[:5]))
    links = [f"https://www.cve.org/CVERecord?id={cid}"]
    for a in csaf_items:
        L.append(f"CISA ICS advisory {a['id']}: {a['title']}")
        if a.get('products'): L.append(f"Advisory products: {'; '.join(a['products'][:10])}")
        v = a['vuln']
        cve_desc = norm(next((d.get('value', '') for d in cna.get('descriptions', []) if d.get('lang', '').startswith('en')), ''))
        if v.get('sum') and norm(v['sum'])[:200] not in cve_desc: L.append(f"Advisory description: {v['sum'][:1200]}")
        for r in v.get('rem', [])[:4]:
            L.append(f"Advisory {r['cat'].replace('_', ' ')}: {r['txt'][:700]}")
        if a.get('url'): links.append(a['url'])
    return '\n'.join(L), links


# ---------------------------------------------------------------- word-for-word check
_ws = re.compile(r'\s+')
def norm(s): return _ws.sub(' ', s or '').strip()


def verbatim(items, text, maxlen=100):
    """keep only strings that appear in the source text word for word (whitespace-normalised, case-sensitive)"""
    t = norm(text); kept, dropped = [], []
    for s in items:
        s2 = norm(s).strip(' .;,')
        if s2 and len(s2) <= maxlen and s2 in t and s2 not in kept: kept.append(s2)
        elif s2: dropped.append(s2)
    return kept, dropped


def check(raw, text):
    """apply the guardrails to one model answer -> (clean record, drop counts)"""
    out, drops, tried = {}, {}, {}
    out['env'] = raw.get('environment') if raw.get('environment') in ('IT', 'OT', 'both') else None
    out['plt'] = [p for p in raw.get('it_platforms', []) if p in IT_PLATFORMS][:4] if out['env'] in ('IT', 'both') else []
    out['ast'] = [a for a in raw.get('ics_assets', []) if a in ICS_ASSETS][:4] if out['env'] in ('OT', 'both') else []
    for k, f in (('affected_products', 'prod'), ('affected_versions', 'aff'), ('fixed_versions', 'fix')):
        kept, dropped = verbatim(raw.get(k, []), text, 100 if f == 'prod' else 80)
        out[f] = kept; tried[f] = len(kept) + len(dropped); drops[f] = len(dropped)
    out['pat'] = raw.get('patch_available') if raw.get('patch_available') in TRI else 'unknown'
    wq = norm(raw.get('workaround_quote', ''))
    tried['wtx'] = 1 if wq else 0; drops['wtx'] = 0
    if wq and (len(wq) > 320 or wq.strip(' .') not in norm(text)):
        drops['wtx'] = 1; wq = ''
    out['wrk'] = raw.get('workaround_available') if raw.get('workaround_available') in TRI else 'unknown'
    if out['wrk'] == 'yes' and not wq: out['wrk'] = 'unknown'      # a workaround claim must be backed by a verbatim quote
    out['wtx'] = wq if out['wrk'] == 'yes' else ''
    out['av'] = raw.get('attack_vector') if raw.get('attack_vector') in ('network', 'adjacent', 'local', 'physical', 'unknown') else 'unknown'
    out['auth'] = raw.get('authentication_required') if raw.get('authentication_required') in TRI else 'unknown'
    return out, drops, tried


# ---------------------------------------------------------------- model
class Engine:
    def __init__(self, key, threads=None):
        from llama_cpp import Llama
        m = MODELS[key]; self.key, self.name = key, m['name']
        path = model_path(key)
        if not path: raise RuntimeError(f'model {key} not available')
        self.llm = Llama(model_path=path, n_ctx=4096, n_threads=threads or os.cpu_count(), n_batch=512, seed=0, verbose=False)

    def ask(self, text):
        r = self.llm.create_chat_completion(
            messages=[{'role': 'system', 'content': SYSTEM}, {'role': 'user', 'content': 'SOURCE TEXT:\n' + text}],
            temperature=0, top_k=1, max_tokens=520, response_format={'type': 'json_object', 'schema': SCHEMA})
        return json.loads(r['choices'][0]['message']['content'])


def model_path(key):
    m = MODELS[key]; d = os.environ.get(m['dir_env'], m['dir'])
    if os.path.isdir(d):
        for f in sorted(os.listdir(d)):
            if f.endswith('.gguf'): return os.path.join(d, f)
    return None


def fetch_model(key):
    if model_path(key): return model_path(key)
    from huggingface_hub import list_repo_files, hf_hub_download
    m = MODELS[key]; d = os.environ.get(m['dir_env'], m['dir'])
    f = next(x for x in list_repo_files(m['repo']) if x.endswith('.gguf') and m['pattern'] in x)
    os.makedirs(d, exist_ok=True)
    return hf_hub_download(m['repo'], f, local_dir=d)


# ---------------------------------------------------------------- CSAF index (OT advisories, full remediation text)
def csaf_index(cache, days=365):
    os.makedirs(f'{cache}/csaf', exist_ok=True)
    since = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days)).strftime('%Y-%m-%d')
    rows = list(csv.reader(io.StringIO(get(CSAF_BASE + 'changes.csv').decode())))
    need = [(p, t) for p, t in rows if t[:10] >= since]

    def one(item):
        p, t = item; fp = f"{cache}/csaf/{p.replace('/', '_')}"
        if os.path.exists(fp):
            o = json.load(open(fp))
            if o.get('_t') == t: return o
        try:
            d = json.loads(get(CSAF_BASE + p))
        except Exception:
            return None
        doc, tr = d.get('document', {}), d.get('document', {}).get('tracking', {})
        prods = []
        def walk(bs):
            for b in bs or []:
                if b.get('category') == 'product_name': prods.append(b.get('name', ''))
                walk(b.get('branches'))
        walk(d.get('product_tree', {}).get('branches'))
        adv = tr.get('id', '')
        o = {'_t': t, 'id': adv, 'title': doc.get('title', ''), 'date': tr.get('initial_release_date', '')[:10], 'products': prods[:12],
             'url': f"https://www.cisa.gov/news-events/ics-advisories/{adv.lower()}" if adv.upper().startswith('ICSA') else '', 'vulns': {}}
        for v in d.get('vulnerabilities', []):
            if not v.get('cve'): continue
            o['vulns'][v['cve']] = {'sum': next((n.get('text', '') for n in v.get('notes', []) if n.get('category') in ('summary', 'description')), ''),
                                   'rem': [{'cat': r.get('category', ''), 'txt': r.get('details', '')} for r in v.get('remediations', [])
                                           if r.get('category') in ('vendor_fix', 'mitigation', 'workaround', 'no_fix_planned', 'none_available')]}
        json.dump(o, open(fp, 'w'))
        return o
    with ThreadPoolExecutor(12) as ex:
        docs = [x for x in ex.map(one, need) if x]
    by = {}
    for a in docs:
        for c, v in a['vulns'].items():
            by.setdefault(c, []).append({**{k: a[k] for k in ('id', 'title', 'date', 'products', 'url')}, 'vuln': v})
    return by


# ---------------------------------------------------------------- one cycle
def candidates(ics_by, days):
    """newest first: CVEs in the radar window (deltaLog), ICS advisory CVEs, recent KEV entries"""
    dates = {}
    try:
        for e in json.loads(get(DELTA)):
            for c in (e.get('new') or []) + (e.get('updated') or []):
                dates[c['cveId']] = max(dates.get(c['cveId'], ''), (c.get('dateUpdated') or e.get('fetchTime') or '')[:10])
    except Exception as ex:
        log('deltaLog unavailable:', ex)
    for c, l in ics_by.items():
        dates[c] = max(dates.get(c, ''), max(a['date'] for a in l))
    cut = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days)).strftime('%Y-%m-%d')
    kev = set()
    try:
        for k in json.loads(get(KEV)).get('vulnerabilities', []):
            kev.add(k['cveID'])
            if k.get('dateAdded', '') >= cut: dates[k['cveID']] = max(dates.get(k['cveID'], ''), k['dateAdded'])
    except Exception as ex:
        log('KEV unavailable:', ex)
    prio = {c: (0 if c in ics_by else 1) for c in dates}            # same date: OT advisories first
    return sorted(dates, key=lambda c: (dates[c], -prio[c], c), reverse=True), dates, kev


def max_cvss(rec):
    best = -1.0
    for c in [rec.get('containers', {}).get('cna', {})] + rec.get('containers', {}).get('adp', []):
        for m in c.get('metrics', []) or []:
            for k, v in m.items():
                if k.startswith('cvssV') and isinstance(v, dict) and isinstance(v.get('baseScore'), (int, float)): best = max(best, v['baseScore'])
    return best


SCOPE_MIN_CVSS = float(os.environ.get('CVE_AI_MIN_CVSS', '7.0'))
def in_scope(cid, rec, ics_by, kev):
    """AI enrichment is spent where it matters: CISA ICS advisory CVEs, KEV entries, CVSS >= 7 (critical/high).
    WordPress plugins (hidden in the page by default) are left to the existing rules."""
    if cid in ics_by or cid in kev: return True
    desc = ' '.join(d.get('value', '') for d in rec.get('containers', {}).get('cna', {}).get('descriptions', []))[:600].lower()
    if re.search(r'wordpress plugin|plugin for wordpress|wordpress theme', desc): return False
    return max_cvss(rec) >= SCOPE_MIN_CVSS


def run_cycle():
    cache = os.environ.get('CVE_AI_CACHE', 'cache-cve-ai'); outdir = os.environ.get('CVE_AI_OUT', 'out-cve-ai')
    budget = float(os.environ.get('CVE_AI_BUDGET', '780')); days = int(os.environ.get('CVE_AI_DAYS', '120'))
    keys = {t: os.environ.get(f'CVE_AI_MODEL_{t.upper()}', 'qwen') for t in ('classify', 'extract')}
    os.makedirs(cache, exist_ok=True); os.makedirs(outdir, exist_ok=True)
    t0 = time.time()
    store_p = f'{cache}/items.json'
    store = json.load(open(store_p)) if os.path.exists(store_p) else {'v': SCHEMA_VERSION, 'items': {}, 'h': {}}
    if store.get('v') != SCHEMA_VERSION: store = {'v': SCHEMA_VERSION, 'items': {}, 'h': {}}
    ics_by = csaf_index(cache)
    todo, dates, kev = candidates(ics_by, days)
    store.setdefault('d', {}); store.setdefault('skip', {})
    todo = [c for c in todo if c not in store['skip'] or store['skip'][c] < dates.get(c, '')]
    log(f'{len(todo)} candidate CVEs, {len(store["items"])} already enriched')
    engines, done, stats = {}, 0, {'drop': {}, 'tried': {}}
    try:
        for k in set(keys.values()): engines[k] = Engine(k)
    except Exception as ex:
        log('::warning::model unavailable, nothing enriched this cycle:', ex)   # the page works as before
        engines = {}
    def enrich_one(cid, rec):
        text, links = source_from_cve(rec, ics_by.get(cid, []))
        h = hashlib.sha1((text + json.dumps(keys)).encode()).hexdigest()[:16]
        if store['h'].get(cid) == h: return 0                            # unchanged since last enrichment
        try:
            raw_c = engines[keys['classify']].ask(text)
            raw_e = raw_c if keys['extract'] == keys['classify'] else engines[keys['extract']].ask(text)
        except Exception as ex:
            log(cid, 'model error:', ex); return 0
        cls, _, _ = check(raw_c, text); ext, drops, tried = check(raw_e, text)
        item = {'env': cls['env'], 'plt': cls['plt'], 'ast': cls['ast'],
                **{k: ext[k] for k in ('prod', 'aff', 'fix', 'pat', 'wrk', 'wtx', 'av', 'auth')},
                'mc': keys['classify'], 'me': keys['extract'], 'src': links, 'at': dt.datetime.now(dt.timezone.utc).strftime('%Y-%m-%dT%H:%MZ'),
                'drop': {k: v for k, v in drops.items() if v}}
        store['items'][cid] = item; store['h'][cid] = h; store['d'][cid] = dates.get(cid, '')
        for k, v in drops.items(): stats['drop'][k] = stats['drop'].get(k, 0) + v
        for k, v in tried.items(): stats['tried'][k] = stats['tried'].get(k, 0) + v
        return 1
    def fetch(cid):
        try: return cid, json.loads(get(cve_url(cid)))
        except Exception: return cid, None
    skipped = 0
    pool = ThreadPoolExecutor(8)
    for i in range(0, len(todo), 16):                                      # records prefetched 16 at a time
        if not engines or time.time() - t0 > budget: break
        for cid, rec in pool.map(fetch, todo[i:i + 16]):
            if not engines or time.time() - t0 > budget: break
            if not rec or rec.get('cveMetadata', {}).get('state') != 'PUBLISHED': continue
            if not in_scope(cid, rec, ics_by, kev):
                store['skip'][cid] = dates.get(cid, ''); skipped += 1; continue
            done += enrich_one(cid, rec)
    pool.shutdown(wait=False)
    log(f'{done} enriched, {skipped} out of scope')
    # keep the window only
    keep = set(dates) | set(list(store['items'])[-30000:])
    store['items'] = {c: v for c, v in store['items'].items() if c in keep}
    store['h'] = {c: v for c, v in store['h'].items() if c in store['items']}
    store['d'] = {c: v for c, v in store['d'].items() if c in store['items']}
    store['skip'] = {c: v for c, v in store['skip'].items() if c in dates}
    store['csaf'] = csaf_stamp()
    json.dump(store, open(store_p, 'w'), separators=(',', ':'))
    pub = {'v': SCHEMA_VERSION, 'models': {k: MODELS[k]['name'] for k in MODELS},
           'generated': dt.datetime.now(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'), 'n': len(store['items']),
           'backlog': sum(1 for c in todo if c not in store['items'] and c not in store['skip']),
           'guardrails': 'extract and classify only; no scoring; product/version/workaround strings verified word for word against the source text',
           'items': store['items']}
    json.dump(pub, open(f'{outdir}/cve-ai.json', 'w'), separators=(',', ':'))
    json.dump({'generated': pub['generated'], 'csaf': store['csaf'], 'd': {**store['skip'], **store['d']}}, open(f'{outdir}/cve-ai-done.json', 'w'), separators=(',', ':'))
    status = {'generated': pub['generated'], 'enriched_this_cycle': done, 'total': pub['n'], 'backlog': pub['backlog'],
              'seconds': round(time.time() - t0), 'models': keys, 'drops': stats}
    json.dump(status, open(f'{outdir}/cve-ai-status.json', 'w'), indent=1)
    log(json.dumps(status))


def csaf_stamp():
    try:
        return max(t for _, t in csv.reader(io.StringIO(get(CSAF_BASE + 'changes.csv').decode())))
    except Exception:
        return ''


def pending():
    """Cheap check (3 small downloads, no model): is there anything new to enrich? Exit 0 = run the AI job, 1 = nothing to do.
    Called from the collector loop that already runs, so no runner is started just to look."""
    repo = os.environ.get('GITHUB_REPOSITORY', 'marco-alderisio/ir-monitor')
    try:
        done = json.loads(get(f"{RAW}/{repo}/cve-data/cve-ai-done.json"))
    except Exception:
        print(json.dumps({'run': True, 'why': 'no published enrichment yet'})); return 0
    d, last = done.get('d', {}), done.get('generated', '')
    new_cve, new_kev = 0, 0
    try:                                                   # only CVEs that arrived since the last run: the backlog is
        for e in json.loads(get(DELTA)):                   # worked through by the runs that new items start, not a trigger
            if (e.get('fetchTime') or '') <= last: continue
            for c in (e.get('new') or []):
                if c['cveId'] not in d: new_cve += 1
    except Exception:
        pass
    cut = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=30)).strftime('%Y-%m-%d')
    try:
        new_kev = sum(1 for k in json.loads(get(KEV)).get('vulnerabilities', []) if k.get('dateAdded', '') >= max(cut, last[:10]) and k['cveID'] not in d)
    except Exception:
        pass
    new_ics = csaf_stamp() > done.get('csaf', '')
    age_h = (dt.datetime.now(dt.timezone.utc) - dt.datetime.fromisoformat(last.replace('Z', '+00:00'))).total_seconds() / 3600 if last else 99
    min_new = int(os.environ.get('CVE_AI_MIN_NEW', '25'))
    run = new_ics or new_kev > 0 or new_cve >= min_new or (new_cve > 0 and age_h >= 6)
    print(json.dumps({'run': run, 'new_cves': new_cve, 'new_kev': new_kev, 'new_ics_advisories': new_ics, 'hours_since_last': round(age_h, 1)}))
    return 0 if run else 1


if __name__ == '__main__':
    if len(sys.argv) > 1 and sys.argv[1] == 'pending':
        sys.exit(pending())
    elif len(sys.argv) > 1 and sys.argv[1] == 'fetch':
        for k in sys.argv[2:] or list(MODELS): print(fetch_model(k))
    else:
        run_cycle()
