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
SCHEMA_VERSION = 3

# ---------------------------------------------------------------- models (benchmark chooses per task)
MODELS = {
    'qwen': {'name': 'Qwen3-4B-Instruct-2507 (Q4_K_M)', 'repo': 'unsloth/Qwen3-4B-Instruct-2507-GGUF', 'pattern': 'Q4_K_M', 'dir_env': 'IR_LLM_TR', 'dir': 'llm-tr'},
    'qwen8': {'name': 'Qwen3-8B (Q4_K_M)', 'repo': 'unsloth/Qwen3-8B-GGUF', 'pattern': 'Q4_K_M', 'dir_env': 'CVE_LLM_8B', 'dir': 'llm-8b', 'no_think': True},
    'phi':  {'name': 'Phi-4-mini-instruct (Q4_K_M)', 'repo': 'bartowski/microsoft_Phi-4-mini-instruct-GGUF', 'pattern': 'Q4_K_M', 'dir_env': 'IR_LLM', 'dir': 'llm'},
}

# ---------------------------------------------------------------- taxonomy (same ids as the page)
IT_PLATFORMS = {
    'windows': 'Windows', 'macos': 'macOS', 'linux': 'Linux', 'esxi': 'ESXi (VMware hypervisor, vCenter)',
    'net': 'Network Devices (routers, switches, firewalls, VPN and security appliances)', 'containers': 'Containers (Docker, Kubernetes)',
    'iaas': 'IaaS (cloud infrastructure)', 'saas': 'SaaS (cloud applications)', 'office': 'Office Suite (Microsoft 365, Office, Exchange, SharePoint)',
    'idp': 'Identity Provider (Entra ID, Okta, AD FS, Keycloak)', 'android': 'Android', 'ios': 'iOS / iPadOS',
}
# The model answers with names (it cannot know ATT&CK codes); the script maps them to ATT&CK for ICS asset IDs.
ICS_ASSET_NAMES = {
    'PLC': ('A0003', 'programmable logic controller, CPU module, soft-PLC runtime'),
    'DCS controller': ('A0017', 'distributed control system controller'),
    'PAC': ('A0018', 'programmable automation controller'),
    'Safety controller': ('A0010', 'safety instrumented system, F-CPU'),
    'HMI': ('A0002', 'operator panel, visualization runtime, operator station'),
    'Engineering workstation': ('A0001', 'engineering / programming / configuration software for automation devices'),
    'Historian': ('A0006', 'process data historian'),
    'Control server': ('A0007', 'SCADA server, MES, building management server, device management server'),
    'Application server': ('A0008', 'licence, update, reporting or asset-management server in OT'),
    'Data gateway': ('A0009', 'OPC / OPC UA server or SDK, protocol converter, serial device server, IIoT edge gateway'),
    'VPN server': ('A0011', 'industrial remote-access gateway'),
    'Jump host': ('A0012', 'remote access host / bastion'),
    'Field I/O': ('A0013', 'I/O modules, drives, sensors, transmitters, motion'),
    'RTU': ('A0004', 'remote terminal unit'),
    'IED': ('A0005', 'intelligent electronic device, protection relay, bay controller'),
    'Router': ('A0014', 'industrial router, cellular router or gateway'),
    'Switch': ('A0015', 'industrial Ethernet switch'),
    'Firewall': ('A0016', 'industrial firewall'),
}
ICS_ASSETS = {v[0]: k for k, v in ICS_ASSET_NAMES.items()}
TRI = ['yes', 'no', 'unknown']
STR = {'type': 'string'}
SCHEMA = {
    'type': 'object',
    'properties': {
        'environment': {'type': 'string', 'enum': ['IT', 'OT', 'both']},
        'it_platforms': {'type': 'array', 'items': {'type': 'string', 'enum': list(IT_PLATFORMS)}, 'maxItems': 2},
        'ics_asset_types': {'type': 'array', 'items': {'type': 'string', 'enum': list(ICS_ASSET_NAMES)}, 'maxItems': 2},
        'affected_products': {'type': 'array', 'items': STR, 'maxItems': 5},
        'affected_ranges': {'type': 'array', 'maxItems': 5, 'items': {'type': 'object', 'properties': {
            'from_version': STR, 'fixed_in_or_below': STR, 'up_to_and_including': STR},
            'required': ['from_version', 'fixed_in_or_below', 'up_to_and_including']}},
        'fixed_versions': {'type': 'array', 'items': STR, 'maxItems': 5},
        'patch_available': {'type': 'string', 'enum': TRI},
        'workaround': {'type': 'string', 'enum': ['described', 'source_says_none', 'not_mentioned']},
        'workaround_quote': STR,
        'attack_vector': {'type': 'string', 'enum': ['network', 'adjacent', 'local', 'physical', 'unknown']},
        'authentication_required': {'type': 'string', 'enum': TRI},
    },
    'required': ['environment', 'it_platforms', 'ics_asset_types', 'affected_products', 'affected_ranges', 'fixed_versions',
                 'patch_available', 'workaround', 'workaround_quote', 'attack_vector', 'authentication_required'],
}

SYSTEM = f"""You extract facts about one software vulnerability for a corporate vulnerability-management tool.
Use ONLY the SOURCE TEXT. Do not use outside knowledge about the product, except to classify the product family.
Never invent products, versions, fixes or workarounds. Never give a severity, score or exploitation status.
Answer with one JSON object that follows the schema.

environment — what the affected technology is:
- "OT": monitors or controls a physical process, machine or facility: PLC, DCS, safety, HMI, SCADA, historian,
  engineering/configuration software for automation, industrial networking and industrial remote access,
  building and facility automation, drives, field devices, industrial IoT gateways, OPC UA servers and SDKs.
- "IT": information processing for the business: enterprise and end-user software, browsers, databases,
  middleware, DevOps and cloud services, web applications and plugins, mobile apps, CAD/PLM/simulation and
  low-code tools, consumer devices, home routers and printers.
- "both": general-purpose technology deployed by design in plant networks as well as corporate ones: operating
  systems and core components (Windows, Linux, OpenSSL), virtualization, enterprise network and security
  appliances (routers, switches, firewalls, VPN gateways) that are not industrial-specific, remote-access /
  IT-management / security agents, backup and storage, hardware, firmware and drivers. Also "both" for an IT
  component (library, web server, OS) that the source says is embedded in an industrial product.
Judge by the PRODUCT, not by the vendor. Examples (not from this text): Siemens Teamcenter PLM -> IT;
Rockwell FactoryTalk View -> OT; Hirschmann industrial switch -> OT; Cisco IOS XE router -> both;
Palo Alto GlobalProtect VPN -> both; Netgear home router -> IT; Microsoft SharePoint -> IT; Windows Server -> both;
zlib used in a Schneider controller -> both.

it_platforms — at most 2 MITRE ATT&CK Enterprise platforms that the product IS or runs on, only if the text or the
product family makes it clear; empty list when environment is OT or when unclear:
{json.dumps(IT_PLATFORMS)}
ics_asset_types — at most 2 MITRE ATT&CK for ICS asset types that the product IS (most specific first); empty list
when environment is IT:
{json.dumps({k: v[1] for k, v in ICS_ASSET_NAMES.items()})}

affected_products — product names copied exactly as written in the source text.
affected_ranges — one entry per affected range. Copy ONLY the version numbers, exactly as written (e.g. "4.2.4",
  "V3.0.1", "7.0.x", "1.10B02"); never add words or symbols like "before", "<", "or later". Use "" for an empty bound:
  from_version = first affected version (omit "0"); fixed_in_or_below = the version the range stops before
  ("less than X", "before X", "prior to X"); up_to_and_including = last affected version ("through X", "X and prior",
  "up to and including X"). For a single affected version put it in up_to_and_including. If the text says
  "All versions", put "All versions" in up_to_and_including.
fixed_versions — version numbers that fix the issue, copied exactly (numbers only, no words); empty if none is stated.
patch_available — "yes" if the source says a fix, update, patch or fixed version exists; "no" if it says no fix is
  available or planned; otherwise "unknown".
workaround — "described" if the source describes a workaround or mitigation other than updating, and copy ONE
  sentence or bullet of it word for word into workaround_quote; "source_says_none" only if the source explicitly
  says no workaround or mitigation exists; otherwise "not_mentioned" with an empty quote. Silence is "not_mentioned".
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
    """affected ranges in plain words; unaffected entries are stated as fixed versions so they are not read as affected"""
    aff, fixed = [], []
    for v in (a.get('versions') or [])[:10]:
        if v.get('versionType') == 'git' or re.fullmatch(r'[0-9a-f]{12,40}', str(v.get('version', ''))): continue
        ver, lt, le = str(v.get('version', '')), v.get('lessThan'), v.get('lessThanOrEqual')
        if v.get('status') == 'affected':
            s = f"affected: version {ver}" if ver not in ('0', '*', '') else 'affected:'
            if lt: s += f" less than {lt}"
            if le: s += f" up to and including {le}"
            aff.append(s)
        elif v.get('status') == 'unaffected' and ver not in ('0', '*', ''):
            fixed.append(f"not affected (fixed) from version {ver}" + (f" within {le}" if le and '*' in str(le) else ''))
    if a.get('defaultStatus'): aff.append(f"default status: {a['defaultStatus']}")
    return '; '.join(aff + fixed[:6])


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


_HEX = re.compile(r'[0-9a-f]{12,40}')
_WORDS = re.compile(r'\b(less than|before|prior|through|and later|or later|up to|including|version)\b', re.I)
def version_like(v):
    """a version token: has a digit, no comparison words, not a commit hash ("All versions" is allowed separately)"""
    return bool(re.search(r'\d', v)) and not _WORDS.search(v) and not _HEX.fullmatch(v) and v != '*'


def quote_ok(q, text):
    """a workaround quote is kept if each of its fragments (sentences / bullets) appears word for word in the source"""
    t = norm(text); frags = [f.strip(' .;:*-') for f in re.split(r'(?<=[.;])\s+|\s+\*\s+', norm(q))]
    frags = [f for f in frags if f]
    return bool(frags) and all(f in t for f in frags) and len(norm(q)) <= 320


def check(raw, text):
    """apply the guardrails to one model answer -> (clean record, drop counts, extracted counts)"""
    out, drops, tried = {}, {}, {}
    out['env'] = raw.get('environment') if raw.get('environment') in ('IT', 'OT', 'both') else None
    out['plt'] = [p for p in raw.get('it_platforms', []) if p in IT_PLATFORMS][:2] if out['env'] in ('IT', 'both') else []
    out['ast'] = [ICS_ASSET_NAMES[a][0] for a in raw.get('ics_asset_types', []) if a in ICS_ASSET_NAMES][:2] if out['env'] in ('OT', 'both') else []
    kept, dropped = verbatim(raw.get('affected_products', []), text, 100)
    out['prod'] = kept; tried['prod'] = len(kept) + len(dropped); drops['prod'] = len(dropped)
    t = norm(text); rng, n_try, n_drop = [], 0, 0
    for r in raw.get('affected_ranges', [])[:5]:
        o = {}
        for k, short in (('from_version', 'f'), ('fixed_in_or_below', 'b'), ('up_to_and_including', 't')):
            v = norm(r.get(k, '')).strip(' .;,')
            if not v or v in ('0', '*'): continue
            n_try += 1
            if len(v) <= 60 and v in t and (version_like(v) or (short == 't' and v == 'All versions')): o[short] = v
            else: n_drop += 1
        if o.get('b') and o.get('t') == o.get('b'): o.pop('t')            # same number given as both bounds: keep "below"
        if o.get('f') and o.get('t') == o.get('f') and not o.get('b'): o.pop('f')   # "from X up to X" = the single version X
        if o.get('b') or o.get('t'):
            if o not in rng: rng.append(o)
    out['aff'] = rng; tried['aff'] = n_try; drops['aff'] = n_drop
    kept, dropped = verbatim(raw.get('fixed_versions', []), text, 60)
    bad = [v for v in kept if not version_like(v)]; kept = [v for v in kept if version_like(v)]; dropped += bad
    out['fix'] = kept; tried['fix'] = len(kept) + len(dropped); drops['fix'] = len(dropped)
    out['pat'] = raw.get('patch_available') if raw.get('patch_available') in TRI else 'unknown'
    w = raw.get('workaround'); wq = norm(raw.get('workaround_quote', ''))
    tried['wtx'] = 1 if (w == 'described' and wq) else 0; drops['wtx'] = 0
    if w == 'described':
        if wq and quote_ok(wq, text): out['wrk'], out['wtx'] = 'yes', wq
        else: out['wrk'], out['wtx'] = 'unknown', ''; drops['wtx'] = 1 if wq else 0     # a claim needs a verbatim quote
    else:
        out['wrk'], out['wtx'] = ('no' if w == 'source_says_none' else 'unknown'), ''
    out['av'] = raw.get('attack_vector') if raw.get('attack_vector') in ('network', 'adjacent', 'local', 'physical', 'unknown') else 'unknown'
    out['auth'] = raw.get('authentication_required') if raw.get('authentication_required') in TRI else 'unknown'
    return out, drops, tried


def range_text(o):
    """display form of a checked range: the numbers are verbatim, the operators are added here"""
    if o.get('t') == 'All versions': return 'All versions'
    hi = f"< {o['b']}" if o.get('b') else (f"≤ {o['t']}" if o.get('f') else o.get('t', ''))
    if o.get('b') and o.get('t'): hi += f" (≤ {o['t']})"
    return f"{o['f']} → {hi}" if o.get('f') else hi


# ---------------------------------------------------------------- plain-language summary (Phase 2, item 5)
SUM_SCHEMA = {'type': 'object', 'properties': {'what_it_is': STR, 'who_is_affected': STR, 'what_to_do': STR},
              'required': ['what_it_is', 'who_is_affected', 'what_to_do']}
SUM_SYSTEM = """You write a short plain-language note about one software vulnerability for IT and OT staff who are not
security specialists. Use ONLY the SOURCE TEXT; never add facts, products, versions or advice that it does not contain.
Never mention a severity, a score, CVSS, EPSS, or whether it is exploited: those are shown separately from official data.
what_it_is: one or two sentences — the weakness and what an attacker could achieve, in everyday words.
who_is_affected: one sentence — the products and versions concerned, as written in the source.
what_to_do: one or two sentences — the fix or update, and any workaround the source gives; if the source gives
none, say to follow the vendor advisory. No preamble, no bullet points."""
TR_SYSTEM = {'fr': 'French', 'it': 'Italian', 'es': 'Spanish'}
_FORBID = re.compile(r'\b(cvss|epss|score|kev|severity|sévérité|gravità|gravedad|exploited in the wild|actively exploited)\b', re.I)
_VTOK = re.compile(r'(?<![\w.])v?\d+(?:\.\d+){1,4}[a-z0-9-]*', re.I)


def summary_ok(sm, text):
    """no score or exploitation claims; every version number and CVE ID it mentions appears in the source text"""
    t = norm(text); body = ' '.join(sm.values())
    if not all(len(v.strip()) >= 8 for v in sm.values()) or len(body) > 900: return False
    if _FORBID.search(body): return False
    if any(tok not in t for tok in _VTOK.findall(body)): return False
    if any(c not in t for c in re.findall(r'CVE-\d{4}-\d+', body)): return False
    return True


# ---------------------------------------------------------------- model
class Engine:
    def __init__(self, key, threads=None):
        from llama_cpp import Llama
        m = MODELS[key]; self.key, self.name, self.no_think = key, m['name'], m.get('no_think', False)
        path = model_path(key)
        if not path: raise RuntimeError(f'model {key} not available')
        self.llm = Llama(model_path=path, n_ctx=4096, n_threads=threads or os.cpu_count(), n_batch=512, seed=0, verbose=False)

    def ask(self, text):
        r = self.llm.create_chat_completion(
            messages=[{'role': 'system', 'content': SYSTEM}, {'role': 'user', 'content': 'SOURCE TEXT:\n' + text + ('\n/no_think' if self.no_think else '')}],
            temperature=0, top_k=1, max_tokens=520, response_format={'type': 'json_object', 'schema': SCHEMA})
        return json.loads(r['choices'][0]['message']['content'])

    def summary(self, text):
        r = self.llm.create_chat_completion(
            messages=[{'role': 'system', 'content': SUM_SYSTEM}, {'role': 'user', 'content': 'SOURCE TEXT:\n' + text + ('\n/no_think' if self.no_think else '')}],
            temperature=0, top_k=1, max_tokens=360, response_format={'type': 'json_object', 'schema': SUM_SCHEMA})
        o = json.loads(r['choices'][0]['message']['content'])
        return {'what': norm(o.get('what_it_is', '')), 'who': norm(o.get('who_is_affected', '')), 'todo': norm(o.get('what_to_do', ''))}

    def translate(self, sm, lang):
        sys_ = (f"Translate the three fields into {TR_SYSTEM[lang]}. Keep product names, version numbers and CVE IDs exactly; "
                "do not add, remove or explain anything. Answer in the same JSON shape.")
        src = json.dumps({'what_it_is': sm['what'], 'who_is_affected': sm['who'], 'what_to_do': sm['todo']}, ensure_ascii=False)
        r = self.llm.create_chat_completion(
            messages=[{'role': 'system', 'content': sys_}, {'role': 'user', 'content': src + ('\n/no_think' if self.no_think else '')}],
            temperature=0, top_k=1, max_tokens=420, response_format={'type': 'json_object', 'schema': SUM_SCHEMA})
        o = json.loads(r['choices'][0]['message']['content'])
        return {'what': norm(o.get('what_it_is', '')), 'who': norm(o.get('who_is_affected', '')), 'todo': norm(o.get('what_to_do', ''))}


def vendor_advisories(rec):
    """vendor advisory / patch links from the CVE record (authoritative references, not AI)"""
    out = []
    for r in (rec.get('containers', {}).get('cna', {}).get('references') or []):
        if set(r.get('tags') or []) & {'vendor-advisory', 'patch'} and r.get('url', '').startswith('http') and r['url'] not in out: out.append(r['url'])
    return out[:3]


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
        log_ = json.loads(get(DELTA))
        new = {c['cveId'] for e in log_ for c in (e.get('new') or [])}
        for e in log_:
            # updated records count only for CVEs published in the window (e.g. a score added after publication);
            # old CVEs whose record was merely edited are skipped unless they are in KEV or an ICS advisory (added below)
            for c in (e.get('new') or []) + [u for u in (e.get('updated') or []) if u['cveId'] in new]:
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


SCOPE_MIN_CVSS = float(os.environ.get('CVE_AI_MIN_CVSS', '9.0'))          # critical: any technology
SCOPE_MIN_CVSS_OT = float(os.environ.get('CVE_AI_MIN_CVSS_OT', '7.0'))    # high: only when the text looks industrial
# generic, public industrial vocabulary (no Lactalis vendor or supplier list ever goes to the runner)
OT_TERMS = re.compile(r'\b(plc|scada|hmi|dcs|rtu|ied|historian|ics|industrial|automation|controller|firmware|modbus|profinet|ethernet/ip|'
                      r'opc[ -]?ua|bacnet|iec ?6\d{4}|dnp3|s7-\d+|simatic|wincc|logix|modicon|ecostruxure|factorytalk|step 7|tia portal|'
                      r'building management|substation|relay|drive|inverter|robot|ot network)\b', re.I)


def in_scope(cid, rec, ics_by, kev):
    """AI time is spent where it matters: CISA ICS advisory CVEs and KEV entries always; critical CVEs (CVSS >= 9);
    high CVEs (CVSS >= 7) whose text looks industrial. WordPress plugins and themes are left to the existing rules."""
    if cid in ics_by or cid in kev: return True
    cna = rec.get('containers', {}).get('cna', {})
    desc = ' '.join(d.get('value', '') for d in cna.get('descriptions', []))[:800]
    if re.search(r'wordpress plugin|plugin for wordpress|wordpress theme', desc, re.I): return False
    sc = max_cvss(rec)
    if sc >= SCOPE_MIN_CVSS: return True
    prod = ' '.join(f"{a.get('vendor', '')} {a.get('product', '')}" for a in (cna.get('affected') or [])[:3])
    return sc >= SCOPE_MIN_CVSS_OT and bool(OT_TERMS.search(f'{prod} {desc}'))


def run_cycle():
    cache = os.environ.get('CVE_AI_CACHE', 'cache-cve-ai'); outdir = os.environ.get('CVE_AI_OUT', 'out-cve-ai')
    budget = float(os.environ.get('CVE_AI_BUDGET', '780')); days = int(os.environ.get('CVE_AI_DAYS', '120'))
    keys = {t: os.environ.get(f'CVE_AI_MODEL_{t.upper()}', 'qwen') for t in ('classify', 'extract')}
    keys['summary'] = os.environ.get('CVE_AI_MODEL_SUMMARY', keys['extract'])
    langs = [l for l in os.environ.get('CVE_AI_LANGS', 'fr,it,es').split(',') if l in TR_SYSTEM]
    tr_key = os.environ.get('CVE_AI_MODEL_TRANSLATE', 'qwen')
    shard = os.environ.get('CVE_AI_SHARD', '')                    # "i/n": catch-up worker i of n (separate output)
    catchup = os.environ.get('CVE_AI_CATCHUP', '') == '1'
    os.makedirs(cache, exist_ok=True); os.makedirs(outdir, exist_ok=True)
    t0 = time.time()
    store_p = f'{cache}/items.json'
    store = json.load(open(store_p)) if os.path.exists(store_p) else {'v': SCHEMA_VERSION, 'items': {}, 'h': {}}
    if store.get('v') != SCHEMA_VERSION: store = {'v': SCHEMA_VERSION, 'items': {}, 'h': {}}
    if not shard:      # take in what other jobs (catch-up workers) have published since this cache was saved
        try:
            pubd = json.loads(get(f"{RAW}/{os.environ.get('GITHUB_REPOSITORY', 'marco-alderisio/ir-monitor')}/cve-data/cve-ai.json", 120))
            if pubd.get('v') == SCHEMA_VERSION:
                for c, v in pubd.get('items', {}).items():
                    if c not in store['items'] or v.get('at', '') > store['items'][c].get('at', ''): store['items'][c] = v
                    store.setdefault('d', {}).setdefault(c, v.get('at', '')[:10])
        except Exception as ex:
            log('published data not read:', ex)
    ics_by = csaf_index(cache)
    todo, dates, kev = candidates(ics_by, days)
    store.setdefault('d', {}); store.setdefault('skip', {})
    todo = [c for c in todo if c not in store['skip'] or store['skip'][c] < dates.get(c, '')]
    if catchup:        # one-off catch-up: the window only, items not enriched yet
        cut = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=int(os.environ.get('CVE_AI_CATCHUP_DAYS', '30')))).strftime('%Y-%m-%d')
        todo = [c for c in todo if dates.get(c, '') >= cut and c not in store['items']]
    if shard:
        i, n = map(int, shard.split('/')); todo = [c for c in todo if int(hashlib.sha1(c.encode()).hexdigest(), 16) % n == i]
    log(f'{len(todo)} candidate CVEs, {len(store["items"])} already enriched')
    engines, done, stats = {}, 0, {'drop': {}, 'tried': {}}
    try:
        for k in {keys['classify'], keys['extract'], keys['summary']}: engines[k] = Engine(k)
    except Exception as ex:
        log('::warning::model unavailable, nothing enriched this cycle:', ex)   # the page works as before
        engines = {}
    def enrich_one(cid, rec):
        text, links = source_from_cve(rec, ics_by.get(cid, []))
        h = hashlib.sha1((text + json.dumps({k: keys[k] for k in ('classify', 'extract')})).encode()).hexdigest()[:16]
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
        item['va'] = vendor_advisories(rec)
        try:                                                          # plain-language summary, checked like the other fields
            sm = engines[keys['summary']].summary(text)
            if summary_ok(sm, text):
                item['sum'] = {'en': sm}; item['ms'] = keys['summary']; stats['sum_ok'] = stats.get('sum_ok', 0) + 1
                if langs and (cid in ics_by or cid in kev):            # FR/IT/ES for KEV and ICS advisory CVEs
                    tr = translator()
                    for l in (langs if tr else []):
                        try:
                            t2 = tr.translate(sm, l)
                            if summary_ok(t2, text): item['sum'][l] = t2
                        except Exception: pass
                    if tr: item['mt'] = tr_key
            else:
                stats['sum_dropped'] = stats.get('sum_dropped', 0) + 1
        except Exception as ex:
            log(cid, 'summary error:', ex)
        store['items'][cid] = item; store['h'][cid] = h; store['d'][cid] = dates.get(cid, '')
        for k, v in drops.items(): stats['drop'][k] = stats['drop'].get(k, 0) + v
        for k, v in tried.items(): stats['tried'][k] = stats['tried'].get(k, 0) + v
        return 1
    _tr = {}
    def translator():
        if 'e' not in _tr:
            try: _tr['e'] = engines[tr_key] if tr_key in engines else Engine(tr_key)
            except Exception as ex: log('translator unavailable:', ex); _tr['e'] = None
        return _tr['e']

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
    store['d'] = {c: store['d'].get(c) or v.get('at', '')[:10] for c, v in store['items'].items()}
    store['skip'] = {c: v for c, v in store['skip'].items() if c in dates}
    store['csaf'] = csaf_stamp()
    if shard:
        tset = set(todo); json.dump({c: store['items'][c] for c in store['items'] if c in tset}, open(f"{outdir}/shard-{shard.replace('/', '-')}.json", 'w'), separators=(',', ':'))
        log(f'shard {shard}: {done} enriched, {skipped} out of scope'); return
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


def merge(files):
    """catch-up: fold worker outputs (shard-*.json) into the published cve-ai.json and cve-ai-done.json"""
    outdir = os.environ.get('CVE_AI_OUT', 'out-cve-ai'); repo = os.environ.get('GITHUB_REPOSITORY', 'marco-alderisio/ir-monitor')
    try: pub = json.loads(get(f"{RAW}/{repo}/cve-data/cve-ai.json", 120))
    except Exception: pub = {'v': SCHEMA_VERSION, 'items': {}}
    try: done = json.loads(get(f"{RAW}/{repo}/cve-data/cve-ai-done.json", 120))
    except Exception: done = {'d': {}, 'csaf': ''}
    if pub.get('v') != SCHEMA_VERSION: pub = {'v': SCHEMA_VERSION, 'items': {}}
    added = 0
    for f in files:
        for c, v in json.load(open(f)).items():
            if c not in pub['items'] or v.get('at', '') > pub['items'][c].get('at', ''):
                pub['items'][c] = v; done['d'][c] = v.get('at', '')[:10]; added += 1
    pub.update({'models': {k: MODELS[k]['name'] for k in MODELS}, 'n': len(pub['items']),
                'generated': dt.datetime.now(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')})
    os.makedirs(outdir, exist_ok=True)
    json.dump(pub, open(f'{outdir}/cve-ai.json', 'w'), separators=(',', ':'))
    json.dump({**done, 'generated': done.get('generated', pub['generated'])}, open(f'{outdir}/cve-ai-done.json', 'w'), separators=(',', ':'))
    log(f'merge: {added} items from {len(files)} workers, {pub["n"]} in total')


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
    elif len(sys.argv) > 1 and sys.argv[1] == 'merge':
        merge(sys.argv[2:])
    elif len(sys.argv) > 1 and sys.argv[1] == 'fetch':
        for k in sys.argv[2:] or list(MODELS): print(fetch_model(k))
    else:
        run_cycle()
