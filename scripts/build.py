#!/usr/bin/env python3
"""
Incident source collector (Python 3.9+, standard library only).

Collects cyber-incident signals from authoritative public sources, normalises them into one
record format and writes manifest.json + monthly chunks (chunks/m-YYYY-MM.json) and status.json.
Runs on GitHub Actions (or any scheduler); nothing runs on a server.

Signal types
  claim       ransomware / extortion leak-site claim (earliest public signal, unverified)
  attack      cyberattack reported in the press, curated by ransomware.live
  disclosure  regulatory disclosure (SEC Form 8-K Item 1.05 / cyber 8.01)
  news        press report (cybersecurity press, food-industry trade press, Google News)
  advisory    government CERT alert / advisory

Industry tagging, relevance and country grouping are left to the consuming application.

Environment variables (all optional)
  IR_OUT        output folder                          (default: site/data)
  IR_PREV       previous incidents.json to merge       (default: cache/incidents.json)
  IR_KEEP_DAYS  history kept                           (default: 1840, about 5 years)
  IR_UA         User-Agent; SEC EDGAR requires a contact e-mail in it
  RL_BASE       ransomware.live API base               (default: https://api.ransomware.live/v2)
  RL_HEADER     extra header for that API, "Name: value" (e.g. a personal api-pro token)
  IR_OFFLINE    comma-separated source keys to skip
"""
import socket, datetime as dt, email.utils, hashlib, html, json, os, re, sys, time, urllib.parse, urllib.request
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor

OUT = os.environ.get('IR_OUT') or 'site/data'
PREV = os.environ.get('IR_PREV') or 'cache/incidents.json'
KEEP_DAYS = int(os.environ.get('IR_KEEP_DAYS') or '1840')   # ~5 years, for 1/2/3/5-year trends
UA = os.environ.get('IR_UA') or 'incident-collector/1.0 (contact: security@example.com)'
RL_BASE = (os.environ.get('RL_BASE') or 'https://api.ransomware.live/v2').rstrip('/')
RL_HEADER = os.environ.get('RL_HEADER', '')
OFFLINE = set(filter(None, os.environ.get('IR_OFFLINE', '').split(',')))
NOW = dt.datetime.now(dt.timezone.utc)

# ----------------------------------------------------------------------------------------------
# SOURCES — edit freely. kind: rss (RSS/Atom), gnews (Google News search), sec, rl, pt, tc
# cat: claims | attacks | regulatory | press | trade | aggregator | gov
# ----------------------------------------------------------------------------------------------
RSS = [
  # Cybersecurity press — incident reporting
  ('bleeping',  'BleepingComputer',      'press', 'en', 'https://www.bleepingcomputer.com/feed/'),
  ('record',    'The Record',            'press', 'en', 'https://therecord.media/feed'),
  ('secweek',   'SecurityWeek',          'press', 'en', 'https://www.securityweek.com/feed/'),
  ('thn',       'The Hacker News',       'press', 'en', 'https://feeds.feedburner.com/TheHackersNews'),
  ('darkread',  'Dark Reading',          'press', 'en', 'https://www.darkreading.com/rss.xml'),
  ('secaff',    'Security Affairs',      'press', 'en', 'https://securityaffairs.com/feed'),
  ('dbnet',     'DataBreaches.net',      'press', 'en', 'https://databreaches.net/feed/'),
  ('csdive',    'Cybersecurity Dive',    'press', 'en', 'https://www.cybersecuritydive.com/feeds/news/'),
  ('register',  'The Register',          'press', 'en', 'https://www.theregister.com/security/headlines.atom'),
  ('lemagit',   'LeMagIT',               'press', 'fr', 'https://www.lemagit.fr/rss/ContentSyndication.xml'),
  ('zataz',     'ZATAZ',                 'press', 'fr', 'https://www.zataz.com/feed/'),
  ('lmi',       'Le Monde Informatique', 'press', 'fr', 'https://www.lemondeinformatique.fr/flux-rss/thematique/securite/rss.xml'),
  ('cs360',     'Cybersecurity360',      'press', 'it', 'https://www.cybersecurity360.it/feed/'),
  ('heise',     'heise Security',        'press', 'de', 'https://www.heise.de/security/rss/news-atom.xml'),
  ('unaaldia',  'Una al día',            'press', 'es', 'https://unaaldia.hispasec.com/feed'),
  ('securitynl','Security.NL',           'press', 'nl', 'https://www.security.nl/rss/headlines.xml'),
  ('sekurak',   'Sekurak',               'press', 'pl', 'https://sekurak.pl/feed/'),
  ('niebezp',   'Niebezpiecznik',        'press', 'pl', 'https://niebezpiecznik.pl/feed/'),
  ('infosecmag','Infosecurity Magazine', 'press', 'en', 'https://www.infosecurity-magazine.com/rss/news/'),
  ('helpnet',   'Help Net Security',     'press', 'en', 'https://www.helpnetsecurity.com/feed/'),
  # Food & dairy trade press (incidents are often reported here first)
  ('fooddive',  'Food Dive',             'trade', 'en', 'https://www.fooddive.com/feeds/news/'),
  ('justfood',  'Just Food',             'trade', 'en', 'https://www.just-food.com/feed/'),
  ('dairyrep',  'DairyReporter',         'trade', 'en', 'https://www.dairyreporter.com/arc/outboundfeeds/rss/'),
  ('foodnav',   'FoodNavigator',         'trade', 'en', 'https://www.foodnavigator.com/arc/outboundfeeds/rss/'),
  ('grocerydive','Grocery Dive',         'trade', 'en', 'https://www.grocerydive.com/feeds/news/'),
  ('foodsafety','Food Safety News',      'trade', 'en', 'https://www.foodsafetynews.com/feed/'),
  ('edairy',    'eDairy News',           'trade', 'en', 'https://en.edairynews.com/feed/'),
  ('agriland',  'Agriland',              'trade', 'en', 'https://www.agriland.ie/feed/'),
  ('itnews_au', 'iTnews (Australia)',    'tech',  'en', 'https://www.itnews.com.au/RSS/rss.ashx'),
  # Government CERTs
  ('cisa',      'CISA advisories',       'gov',   'en', 'https://www.cisa.gov/cybersecurity-advisories/all.xml'),
  ('certfr',    'CERT-FR alertes',       'gov',   'fr', 'https://www.cert.ssi.gouv.fr/alerte/feed/'),
  ('certfr_a',  'CERT-FR actualité',     'gov',   'fr', 'https://www.cert.ssi.gouv.fr/actualite/feed/'),
  ('ncsc',      'NCSC UK',               'gov',   'en', 'https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml'),
  ('ccs',       'Canadian Centre for Cyber Security', 'gov', 'en', 'https://www.cyber.gc.ca/api/cccs/atom/v1/get?feed=alerts_advisories&lang=en'),
  ('acn',       'CSIRT Italia (ACN)',    'gov',   'it', 'https://www.acn.gov.it/portale/feedrss/-/journal/rss/20119/723192'),
  ('incibe',    'INCIBE-CERT (Spain)',   'gov',   'es', 'https://www.incibe.es/incibe-cert/alerta-temprana/avisos/feed'),
  ('certpl',    'CERT Polska',           'gov',   'en', 'https://cert.pl/en/rss.xml'),
  ('ncsc_nl',   'NCSC Netherlands',      'gov',   'nl', 'https://advisories.ncsc.nl/rss/advisories'),
  ('ncsc_nl_news','NCSC Netherlands news', 'gov',  'nl', 'https://feeds.ncsc.nl/nieuws.rss'),
  ('dtc_nl',    'Digital Trust Center (NL)', 'gov', 'nl', 'https://www.digitaltrustcenter.nl/rss.xml'),
  ('ic3',       'FBI IC3 advisories',    'gov',   'en', 'https://www.ic3.gov/PSA/RSS'),
]
# Google News searches: the fastest general aggregator. One query per language/edition.
GNEWS = [
  ('gn_en', 'en', 'US', '(cyberattack OR ransomware OR "cyber attack" OR hackers OR "data breach") (dairy OR cheese OR milk OR creamery OR yogurt OR "food company" OR "food manufacturer" OR "food producer" OR meat OR poultry OR brewery OR "agricultural cooperative")'),
  ('gn_uk', 'en', 'GB', '(cyberattack OR ransomware OR "cyber attack") (dairy OR "food firm" OR "food supplier" OR supermarket OR "food manufacturer")'),
  ('gn_au', 'en', 'AU', '(cyberattack OR ransomware OR "cyber attack") (dairy OR milk OR "food company" OR "food manufacturer")'),
  ('gn_fr', 'fr', 'FR', '(cyberattaque OR rançongiciel OR ransomware OR piratage) (laiterie OR fromagerie OR lait OR agroalimentaire OR "coopérative laitière" OR "groupe alimentaire")'),
  ('gn_it', 'it', 'IT', '("attacco informatico" OR ransomware OR "attacco hacker") (caseificio OR latte OR lattiero OR alimentare OR "industria alimentare")'),
  ('gn_es', 'es', 'ES', '(ciberataque OR ransomware OR hackeo) (láctea OR lácteos OR leche OR alimentaria OR "empresa de alimentos")'),
  ('gn_mx', 'es', 'MX', '(ciberataque OR ransomware OR hackeo) (lácteos OR leche OR alimentos)'),
  ('gn_br', 'pt', 'BR', '("ataque hacker" OR ransomware OR "ataque cibernético") (laticínios OR leite OR alimentos OR frigorífico)'),
  # site-restricted searches: trade titles and outlets whose own feeds block automated readers
  ('gn_trade_en', 'en', 'US', '(cyberattack OR ransomware OR "cyber attack" OR "data breach" OR hackers) (site:foodmanufacturing.com OR site:foodprocessing.com OR site:dairyreporter.com OR site:just-food.com OR site:foodnavigator.com OR site:foodnavigator-usa.com OR site:fooddive.com OR site:supermarketnews.com OR site:dairyherd.com OR site:dairyfoods.com)'),
  ('gn_trade_fr', 'fr', 'FR', '(cyberattaque OR rançongiciel OR ransomware OR piratage) (site:lsa-conso.fr OR site:processalimentaire.com OR site:rayon-boissons.com OR site:reussir.fr OR site:lafranceagricole.fr OR site:linfo-durable.fr OR site:agra.fr)'),
  ('gn_cybernews', 'en', 'US', '(ransomware OR breach OR cyberattack OR hackers) site:cybernews.com'),
  ('gn_indcyber', 'en', 'US', '(cyberattack OR ransomware OR breach OR hackers OR attack OR OT OR ICS) site:industrialcyber.co'),
  ('gn_rhc', 'it', 'IT', '(attacco OR ransomware OR "data breach" OR violazione) site:redhotcyber.com'),
  ('gn_de', 'de', 'DE', '(Cyberangriff OR Ransomware OR Hackerangriff) (Molkerei OR Käserei OR Lebensmittel OR Milch)'),
  ('gn_trade_en2', 'en', 'GB', '(cyberattack OR ransomware OR "cyber attack" OR "data breach" OR hackers OR "IT outage") (site:thegrocer.co.uk OR site:foodbusinessnews.net OR site:grocerydive.com OR site:progressivegrocer.com OR site:foodsafetynews.com OR site:meatpoultry.com OR site:foodengineeringmag.com OR site:dairyreporter.com OR site:agriland.ie OR site:farmersweekly.co.uk)'),
  ('gn_gov', 'en', 'US', '(cyberattack OR ransomware OR "cyber attack" OR warning OR alert OR Cyberangriff OR cyberattaque) (site:ncsc.admin.ch OR site:bacs.admin.ch OR site:bsi.bund.de OR site:ccb.belgium.be OR site:safeonweb.be OR site:cyber.gov.au)'),
  ('gn_cisoadv', 'pt', 'BR', '(ataque OR ransomware OR vazamento OR hacker OR incidente) site:cisoadvisor.com.br'),
  ('gn_trade_de', 'de', 'DE', '(Cyberangriff OR Hackerangriff OR Ransomware OR IT-Angriff OR Datenleck) (site:lebensmittelzeitung.net OR site:agrarheute.com OR site:lebensmittelpraxis.de OR site:moproweb.de OR site:food-service.de OR site:topagrar.com)'),
  # more Lactalis footprint countries, in their own language
  ('gn_ca', 'en', 'CA', '(cyberattack OR ransomware OR "cyber attack" OR "data breach") (dairy OR cheese OR milk OR "food company" OR "food processor" OR grocery)'),
  ('gn_cafr', 'fr', 'CA', '(cyberattaque OR rançongiciel OR ransomware OR "attaque informatique") (laitier OR fromagerie OR lait OR alimentaire OR épicerie)'),
  ('gn_nl', 'nl', 'NL', '(cyberaanval OR ransomware OR hackers OR datalek) (zuivel OR kaas OR melk OR voedingsmiddelen OR levensmiddelen)'),
  ('gn_pl', 'pl', 'PL', '(cyberatak OR ransomware OR "atak hakerski" OR wyciek) (mleczarnia OR mleko OR spożywcza OR żywność OR "spółdzielnia mleczarska")'),
  ('gn_pt', 'pt', 'PT', '(ciberataque OR ransomware OR "ataque informático") (lacticínios OR leite OR alimentar OR queijo)'),
  ('gn_ar', 'es', 'AR', '(ciberataque OR ransomware OR hackeo) (láctea OR lácteos OR leche OR alimentos OR alimenticia)'),
  ('gn_co', 'es', 'CO', '(ciberataque OR ransomware OR hackeo) (lácteos OR leche OR alimentos OR alimenticia)'),
  ('gn_cl', 'es', 'CL', '(ciberataque OR ransomware OR hackeo) (lácteos OR leche OR alimentos OR alimenticia)'),
  ('gn_in', 'en', 'IN', '(cyberattack OR ransomware OR "data breach") (dairy OR milk OR "food company" OR FMCG)'),
  ('gn_id', 'id', 'ID', '("serangan siber" OR ransomware OR peretasan OR "kebocoran data") (susu OR makanan OR "perusahaan makanan")'),
  ('gn_tr', 'tr', 'TR', '("siber saldırı" OR "fidye yazılımı" OR ransomware OR hacker) (süt OR gıda OR peynir)'),
  # Dutch agrifood & dairy cyber resilience: NCSC partnership "Agrifood Cyberweerbaarheid" (FrieslandCampina, AgroConnect...),
  # Dutch dairy association NZO / ZuivelNL — no feeds of their own, found through Google News
  ('gn_nl_agri', 'nl', 'NL', '("Agrifood Cyberweerbaarheid" OR cyberweerbaarheid OR cyberaanval OR ransomware OR cybersecurity OR hack) (zuivel OR agrifood OR ZuivelNL OR "Nederlandse Zuivel Organisatie" OR AgroConnect OR FrieslandCampina OR melkveehouderij)'),
  ('gn_ae', 'ar', 'AE', '("هجوم سيبراني" OR "برامج الفدية" OR اختراق) (ألبان OR حليب OR أغذية)'),
]
SEC_QUERIES = [('"Item 1.05"', {'1.05'}), ('"cybersecurity incident"', {'1.05', '8.01'})]

# Cyber screening of press items. A STRONG term is enough on its own. A WEAK term (disruption, outage, breach,
# incident...) also appears in non-cyber news (a supply problem, a plant fire, a breach of contract), so it counts
# only together with a cyber/IT context word. Example kept out: "service headwinds disrupt yogurt business" (8 Dec 2026).
CYBER_STRONG = re.compile(r"ransom|cyber[\s-]?att?a(?:ck|que)|cyber[\s-]?incident|cyber[\s-]?security incident|cyberangriff|hackerangriff|it-angriff|attacco (?:informatico|hacker)|ciberataque|ataque (?:hacker|cibern|inform)|"
                          r"\bhack(?:ed|ers?|eo|ing)?\b|piratage|piraté|hacké|data (?:leak|theft|breach)|fuite de donn|vazamento de dados|datenleck|extortion|extorsion|stolen data|"
                          r"malware|wiper|ddos|phishing|unauthori[sz]ed access|acc[eè]s non autoris|accesso non autorizzato|acceso no autorizado|unbefugte[nr]? zugriff|\b(?:qilin|akira|lockbit|clop|cl0p|anubis|shinyhunters|scattered spider|medusa|safepay|dragonforce|everest|black ?basta|play ransomware|inc ransom|hunters international|rhysida|8base|lynx)\b|cyberaanval|datalek|cyberatak|atak hakersk|wyciek danych|serangan siber|peretasan|kebocoran data|siber saldır|fidye|"
                          r"هجوم سيبراني|اختراق|الفدية|サイバー攻撃|ランサム|不正アクセス|情報漏洩|网络攻击|勒索|数据泄露|해킹|랜섬|사이버 공격|개인정보 유출", re.I)
CYBER_WEAK = re.compile(r"\b(?:breach|violazione|brecha|intrusion|compromis|outage|systems? (?:down|offline)|shut ?down|disrupt|incident|panne|sabotage|attack|attaque|attacco|ataque|angriff|aanval|atak|serangan|saldırı)", re.I)
CYBER_CONTEXT = re.compile(r"cyber|hacker|\bIT\b|informati|computer|network|server|digital|data|donn[ée]es|\bdati\b|datos|dados|daten|gegevens|dane|online|system|syst[eè]me|sistem|"
                           r"software|cloud|e-?mail|website|portal|password|account|credential|customer|client|personal|payment|card|patient|employee|notif|encrypt|chiffr|security|sécurité|sicurezza|seguridad|segurança|sicherheit|beveiliging|bezpiecze", re.I)
GN_PRESS = {'gn_indcyber', 'gn_cybernews', 'gn_rhc', 'gn_cisoadv', 'gn_gov'}   # Google News searches of cyber-security outlets and CERTs
def is_cyber(text):
    return bool(CYBER_STRONG.search(text) or (CYBER_WEAK.search(text) and CYBER_CONTEXT.search(text)))
# cyber-security press: every item is about cyber security, so a broad incident vocabulary is enough
INCIDENT_RE = re.compile(CYBER_STRONG.pattern + r"|breach|violazione|brecha|intrusion|compromis|outage|systems? (?:down|offline)|shut ?down|disrupt|incident|wyciek|incydent", re.I)

def log(*a): print(*a, file=sys.stderr, flush=True)

def fetch(url, timeout=25, headers=None, tries=2):
    h = {'User-Agent': UA, 'Accept': '*/*'}
    h.update(headers or {})
    last = None
    for i in range(tries):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=h), timeout=timeout) as r:
                return r.read()
        except Exception as e:
            last = e
            if isinstance(e, (TimeoutError, socket.timeout)) or 'timed out' in str(e): break   # a site that lets the read hang is blocking us: do not wait twice
            time.sleep(2 + 3 * i)
    raise last

TAG_RE = re.compile(r'<[^>]+>')
def text(s):
    if s is None: return ''
    s = html.unescape(TAG_RE.sub(' ', str(s)))
    return re.sub(r'\s+', ' ', s).strip()

def iso(v, tz=None):
    """Any date (ISO, RFC 822, epoch) -> ISO 8601 UTC string, or ''.
    A date without a time zone is read in `tz` (the source's own local time, e.g. 'Europe/Luxembourg'), otherwise as UTC."""
    if not v: return ''
    if isinstance(v, (int, float)):
        return dt.datetime.fromtimestamp(v / (1000 if v > 1e11 else 1), dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    s = str(v).strip()
    try:
        d = email.utils.parsedate_to_datetime(s)
    except Exception:
        d = None
    if d is None:
        try:
            d = dt.datetime.fromisoformat(s.replace('Z', '+00:00').replace(' ', 'T', 1))
        except Exception:
            m = re.match(r'(\d{4}-\d{2}-\d{2})', s)
            if not m: return ''
            d = dt.datetime.fromisoformat(m.group(1))
    if d.tzinfo is None:
        try:
            from zoneinfo import ZoneInfo
            d = d.replace(tzinfo=ZoneInfo(tz) if tz else dt.timezone.utc)
        except Exception:
            d = d.replace(tzinfo=dt.timezone.utc)
    d = d.astimezone(dt.timezone.utc)
    if d > NOW + dt.timedelta(minutes=5): d = NOW    # a date in the future is a time-zone error at the source: use the collection time
    return d.strftime('%Y-%m-%dT%H:%M:%SZ')

def norm(s): return re.sub(r'[^a-z0-9]+', '', text(s).lower())
def hid(*parts): return hashlib.sha1('|'.join(parts).encode()).hexdigest()[:14]
def domain_of(s):
    s = (s or '').strip().lower()
    if not s or '.onion' in s: return ''
    s = re.sub(r'^[a-z]+://', '', s).split('/')[0].split(':')[0]
    s = re.sub(r'^www\d?\.', '', s)
    return s if re.match(r'^[a-z0-9.-]+\.[a-z]{2,}$', s) else ''
def safe_url(u):
    u = (u or '').strip()
    return u if u.startswith('https://') or (u.startswith('http://') and '.onion' not in u) else ''

def rec(**k):
    r = {'id': '', 'type': '', 't': '', 'title': '', 'victim': '', 'domain': '', 'country': '', 'sector': '', 'actor': '',
         'summary': '', 'url': '', 'src': '', 'lang': '', 'srcs': []}
    r.update({a: b for a, b in k.items() if b not in (None, '')})
    r['title'] = r['title'][:300]; r['summary'] = r['summary'][:600]
    r['country'] = (r['country'] or '').upper()[:2] if re.match(r'^[A-Za-z]{2}$', r['country'] or '') else ''
    return r

# ---------------------------------------------------------------- claims (leak sites)
def claim(victim, group, when, country='', sector='', website='', desc='', url='', src=''):
    victim = text(victim); group = text(group).lower()
    if not victim or not group: return None
    d = domain_of(website) or domain_of(victim)
    return rec(id='c' + hid(norm(victim), group), type='claim', t=iso(when), title=victim, victim=victim, domain=d,
               country=country, sector=text(sector).replace('Not Found', ''), actor=group, summary=text(desc)[:600],
               url=safe_url(url) or f'https://www.ransomware.live/group/{urllib.parse.quote(group)}', src=src)

def src_rl_victims():
    h = dict([RL_HEADER.split(':', 1)]) if ':' in RL_HEADER else {}
    data = json.loads(fetch(RL_BASE + '/recentvictims', headers={k.strip(): v.strip() for k, v in h.items()}))
    if isinstance(data, dict): data = data.get('victims') or data.get('data') or []
    out = []
    for x in data:
        u = x.get('url') or ''
        out.append(claim(x.get('post_title') or x.get('victim'), x.get('group_name') or x.get('group'),
                         x.get('discovered') or x.get('published'), x.get('country'), x.get('activity') or x.get('sector'),
                         x.get('website') or x.get('domain'), x.get('description'), u if 'ransomware.live' in u else '', 'rl'))
    return out

def src_rl_attacks():
    h = dict([RL_HEADER.split(':', 1)]) if ':' in RL_HEADER else {}
    data = json.loads(fetch(RL_BASE + '/recentcyberattacks', headers={k.strip(): v.strip() for k, v in h.items()}))
    if isinstance(data, dict): data = data.get('cyberattacks') or data.get('data') or []
    out = []
    for x in data:
        title = text(x.get('title') or x.get('victim') or '')
        if not title: continue
        url = safe_url(x.get('url') or x.get('link'))
        out.append(rec(id='a' + hid(norm(url or title)), type='attack', t=iso(x.get('date') or x.get('added') or x.get('published')),
                       title=title, victim=text(x.get('victim') or ''), domain=domain_of(x.get('domain') or ''),
                       country=x.get('country') or '', summary=text(x.get('summary') or x.get('description') or ''),
                       url=url, src='rl_att'))
    return out

def _pt_site(x):
    m = re.search(r"href='([^']+)'", x.get('post_title') or '')
    return m.group(1) if m else ''

def src_pt():   # privtools mirror of ransomware.live (fields wrapped in HTML), last 30 days, refreshed ~3x/day
    data = json.loads(fetch('https://raw.githubusercontent.com/privtools/ransomposts/main/assets/recent.json', timeout=90))
    return [claim(x.get('post_title'), x.get('group_name'), x.get('discovered'), x.get('country'), x.get('activity'), _pt_site(x), '', '', 'pt') for x in data]

def src_pt_full():   # one-off history bootstrap when no previous data exists (~45 MB)
    lf = os.environ.get('IR_PT_FULL_FILE')
    data = json.load(open(lf)) if lf else json.loads(fetch('https://raw.githubusercontent.com/privtools/ransomposts/main/assets/victims.json', timeout=240))
    cut = (NOW - dt.timedelta(days=KEEP_DAYS)).strftime('%Y-%m-%d')
    return [claim(x.get('post_title'), x.get('group_name'), x.get('discovered'), x.get('country'), x.get('activity'), _pt_site(x), '', '', 'pt')
            for x in data if str(x.get('discovered', ''))[:10] >= cut]

def src_rw_archive():   # ransomwatch (J. Highet), frozen archive: covers the months before the ransomware.live mirror (2020-2021)
    data = json.loads(fetch('https://raw.githubusercontent.com/joshhighet/ransomwatch/main/posts.json', timeout=120))
    cut = (NOW - dt.timedelta(days=KEEP_DAYS)).strftime('%Y-%m-%d')
    return [claim(x.get('post_title'), x.get('group_name'), x.get('discovered'), '', '', '', '', '', 'rw')
            for x in data if cut <= str(x.get('discovered', ''))[:10] < '2022-01-01']

def src_tc():   # ThreatCluster, independent first-hand collector
    data = json.loads(fetch('https://raw.githubusercontent.com/Jam0k/Ransomware-Intel/main/data/victims.json'))
    return [claim(x.get('victim'), x.get('group'), x.get('discovered'), x.get('country'), x.get('sector'), x.get('website'), '', '', 'tc')
            for x in data.get('victims', [])]

# ---------------------------------------------------------------- Cyberwatch (press-reported cyberattacks, curated)
# Valéry Rieß-Marchive (LeMagIT) curates cyberattacks reported in the world press from Google News searches in
# ~25 languages, checked manually; the same data feeds ransomware.live's "cyberattacks" and LeMagIT's Cyberhebdo.
# Served by GitHub (open CORS), so the page can also read it directly.
ISO3 = {x[:3]: x[3:] for x in "ABWAW AFGAF AGOAO AIAAI ALAAX ALBAL ANDAD AREAE ARGAR ARMAM ASMAS ATAAQ ATFTF ATGAG AUSAU AUTAT AZEAZ BDIBI BELBE BENBJ BESBQ BFABF BGDBD BGRBG BHRBH BHSBS BIHBA BLMBL BLRBY BLZBZ BMUBM BOLBO BRABR BRBBB BRNBN BTNBT BVTBV BWABW CAFCF CANCA CCKCC CHECH CHLCL CHNCN CIVCI CMRCM CODCD COGCG COKCK COLCO COMKM CPVCV CRICR CUBCU CUWCW CXRCX CYMKY CYPCY CZECZ DEUDE DJIDJ DMADM DNKDK DOMDO DZADZ ECUEC EGYEG ERIER ESHEH ESPES ESTEE ETHET FINFI FJIFJ FLKFK FRAFR FROFO FSMFM GABGA GBRGB GEOGE GGYGG GHAGH GIBGI GINGN GLPGP GMBGM GNBGW GNQGQ GRCGR GRDGD GRLGL GTMGT GUFGF GUMGU GUYGY HKGHK HMDHM HNDHN HRVHR HTIHT HUNHU IDNID IMNIM INDIN IOTIO IRLIE IRNIR IRQIQ ISLIS ISRIL ITAIT JAMJM JEYJE JORJO JPNJP KAZKZ KENKE KGZKG KHMKH KIRKI KNAKN KORKR KOSXK KWTKW LAOLA LBNLB LBRLR LBYLY LCALC LIELI LKALK LSOLS LTULT LUXLU LVALV MACMO MAFMF MARMA MCOMC MDAMD MDGMG MDVMV MEXMX MHLMH MKDMK MLIML MLTMT MMRMM MNEME MNGMN MNPMP MOZMZ MRTMR MSRMS MTQMQ MUSMU MWIMW MYSMY MYTYT NAMNA NCLNC NERNE NFKNF NGANG NICNI NIUNU NLDNL NORNO NPLNP NRUNR NZLNZ OMNOM PAKPK PANPA PCNPN PERPE PHLPH PLWPW PNGPG POLPL PRIPR PRKKP PRTPT PRYPY PSEPS PYFPF QATQA REURE ROURO RUSRU RWARW SAUSA SDNSD SENSN SGPSG SGSGS SHNSH SJMSJ SLBSB SLESL SLVSV SMRSM SOMSO SPMPM SRBRS SSDSS STPST SURSR SVKSK SVNSI SWESE SWZSZ SXMSX SYCSC SYRSY TCATC TCDTD TGOTG THATH TJKTJ TKLTK TKMTM TLSTL TONTO TTOTT TUNTN TURTR TUVTV TWNTW TZATZ UGAUG UKRUA UMIUM URYUY USAUS UZBUZ VATVA VCTVC VENVE VGBVG VIRVI VNMVN VUTVU WLFWF WSMWS XKXXK YEMYE ZAFZA ZMBZM ZWEZW".split()}
CW_URL = 'https://raw.githubusercontent.com/Casualtek/Cyberwatch/main/cyberattacks.json'
def src_cw():
    data = json.loads(fetch(CW_URL, timeout=90))
    cut = (NOW - dt.timedelta(days=KEEP_DAYS)).strftime('%Y-%m-%d')
    out = []
    for x in data:
        d = str(x.get('date') or x.get('added') or '')[:10]
        if d < cut: continue
        victim = text(x.get('victim')); url = safe_url(x.get('url'))
        if not victim and not url: continue
        out.append(rec(id='a' + hid(norm(url or victim)), type='attack', t=iso(d), title=text(x.get('title')) or victim, victim=victim,
                       domain=domain_of(x.get('domain') or ''), country=ISO3.get(str(x.get('country') or '').upper(), ''),
                       summary=text(x.get('summary') or x.get('description')), url=url, src='cw', lang='fr'))
    return out

# ---------------------------------------------------------------- SEC EDGAR 8-K
def src_sec():
    out, start = [], (NOW - dt.timedelta(days=60)).strftime('%Y-%m-%d')
    for q, want in SEC_QUERIES:
        variants = [{'q': q, 'forms': '8-K', 'dateRange': 'custom', 'startdt': start, 'enddt': NOW.strftime('%Y-%m-%d')},
                    {'q': q, 'forms': '8-K', 'startdt': start, 'enddt': NOW.strftime('%Y-%m-%d')},
                    {'q': q, 'forms': '8-K'}]
        j, last = None, None
        for v in variants:
            try:
                j = json.loads(fetch('https://efts.sec.gov/LATEST/search-index?' + urllib.parse.urlencode(v), headers={'Accept': 'application/json'}, tries=1)); break
            except Exception as e:
                last = e; time.sleep(1)
        if j is None: raise last
        for h in (j.get('hits') or {}).get('hits', []):
            s = h.get('_source') or {}
            items = set(s.get('items') or [])
            if not items & want: continue
            name = re.sub(r'\s*\(CIK[^)]*\)', '', (s.get('display_names') or [''])[0]).strip()
            name = re.sub(r'\s{2,}', ' ', name)
            adsh = s.get('adsh') or h.get('_id', '').split(':')[0]
            fn = h.get('_id', '').split(':')[1] if ':' in h.get('_id', '') else ''
            cik = str(int((s.get('ciks') or ['0'])[0]))
            url = f'https://www.sec.gov/Archives/edgar/data/{cik}/{adsh.replace("-", "")}/{fn}' if fn else \
                  f'https://www.sec.gov/cgi-bin/browse-edgar?action=getcompany&CIK={cik}&type=8-K'
            it = 'Item 1.05 — material cybersecurity incident' if '1.05' in items else 'Item 8.01 — cybersecurity incident (other event)'
            loc = ', '.join(s.get('biz_locations') or [])
            out.append(rec(id='s' + hid(adsh), type='disclosure', t=iso(s.get('file_date')), title=f'{name} — SEC Form {s.get("form", "8-K")} {it.split(" —")[0]}',
                           victim=name, country='US', sector='SIC ' + ','.join(s.get('sics') or []), summary=f'{it}. Filed {s.get("file_date", "")}' + (f'; business location {loc}' if loc else '') + '.',
                           url=url, src='sec'))
        time.sleep(0.5)
    return out

# ---------------------------------------------------------------- RansomLook (second, independent leak-site tracker)
def src_rlook():
    data = json.loads(fetch('https://www.ransomlook.io/api/recent'))
    return [claim(x.get('post_title'), x.get('group_name'), iso(x.get('discovered'), 'Europe/Luxembourg'), '', '', '', x.get('description'),
                  'https://www.ransomlook.io/group/' + urllib.parse.quote(str(x.get('group_name') or '')), 'rlook')
            for x in data if str(x.get('private')).lower() != 'true']

# ---------------------------------------------------------------- Ransomfeed (third independent leak-site tracker, Italy)
RF_CC = {'usa': 'US', 'united states': 'US', 'canada': 'CA', 'mexico': 'MX', 'brazil': 'BR', 'argentina': 'AR', 'chile': 'CL', 'colombia': 'CO', 'peru': 'PE',
         'venezuela': 'VE', 'ecuador': 'EC', 'uruguay': 'UY', 'italy': 'IT', 'france': 'FR', 'spain': 'ES', 'portugal': 'PT', 'germany': 'DE', 'austria': 'AT',
         'switzerland': 'CH', 'belgium': 'BE', 'netherlands': 'NL', 'luxembourg': 'LU', 'united kingdom': 'GB', 'uk': 'GB', 'ireland': 'IE', 'poland': 'PL',
         'czech republic': 'CZ', 'czechia': 'CZ', 'slovakia': 'SK', 'hungary': 'HU', 'romania': 'RO', 'bulgaria': 'BG', 'greece': 'GR', 'croatia': 'HR',
         'slovenia': 'SI', 'serbia': 'RS', 'sweden': 'SE', 'norway': 'NO', 'denmark': 'DK', 'finland': 'FI', 'russia': 'RU', 'ukraine': 'UA', 'turkey': 'TR',
         'türkiye': 'TR', 'israel': 'IL', 'egypt': 'EG', 'morocco': 'MA', 'algeria': 'DZ', 'tunisia': 'TN', 'south africa': 'ZA', 'nigeria': 'NG', 'kenya': 'KE',
         'saudi arabia': 'SA', 'united arab emirates': 'AE', 'uae': 'AE', 'qatar': 'QA', 'kuwait': 'KW', 'india': 'IN', 'pakistan': 'PK', 'indonesia': 'ID',
         'malaysia': 'MY', 'singapore': 'SG', 'thailand': 'TH', 'vietnam': 'VN', 'philippines': 'PH', 'china': 'CN', 'hong kong': 'HK', 'taiwan': 'TW',
         'japan': 'JP', 'south korea': 'KR', 'korea': 'KR', 'australia': 'AU', 'new zealand': 'NZ', 'kazakhstan': 'KZ'}
def src_ransomfeed():
    out = []
    for x in parse_feed(fetch('https://ransomfeed.it/rss-complete.php')):
        d = text(x['desc'])
        m = re.search(r'group called (.+?) claims attack for (.+?)\s*\.\s*The target comes from (.+?)\s*\.', d)
        if not m: continue
        group, victim, country = m.group(1).strip(), m.group(2).strip(), m.group(3).strip()
        out.append(claim(victim, group, x['date'], RF_CC.get(country.lower(), ''), '', '', '', safe_url(x['link']), 'ransomfeed'))
    return out

# ---------------------------------------------------------------- official breach notices
def src_hibp():   # Have I Been Pwned: confirmed data breaches, dated when publicly listed
    data = json.loads(fetch('https://haveibeenpwned.com/api/v3/breaches', timeout=90))
    cut = (NOW - dt.timedelta(days=120)).strftime('%Y-%m-%d')
    out = []
    for x in data:
        if str(x.get('AddedDate', ''))[:10] < cut or x.get('IsSpamList') or x.get('IsFabricated'): continue
        name = text(x.get('Title') or x.get('Name'))
        out.append(rec(id='h' + hid(str(x.get('Name'))), type='disclosure', t=iso(x.get('AddedDate')), title=f'{name} — data breach confirmed by Have I Been Pwned',
                       victim=name, domain=domain_of(x.get('Domain') or ''),
                       summary=f"Breach date {x.get('BreachDate', '?')}; {x.get('PwnCount', 0):,} accounts; data: {', '.join((x.get('DataClasses') or [])[:6])}. {text(x.get('Description'))}"[:600],
                       url=f"https://haveibeenpwned.com/Breach/{urllib.parse.quote(str(x.get('Name')))}", src='hibp'))
    return out

def src_ca_ag():   # California Attorney General — data breach notifications (SB 24)
    page = fetch('https://oag.ca.gov/privacy/databreach/list').decode('utf-8', 'replace')
    out = []
    for row in re.findall(r'<tr class="(?:odd|even)[^"]*">(.*?)</tr>', page, re.S):
        m = re.search(r'<a href="([^"]+)">([^<]+)</a>', row)
        cells = re.findall(r'<td[^>]*>(.*?)</td>', row, re.S)
        if not m or len(cells) < 3: continue
        url, name = m.group(1), text(m.group(2))
        bd = ', '.join(re.findall(r'class="date-display-single">([^<]+)<', cells[1])) or '?'
        rep = text(cells[2])
        try: t = dt.datetime.strptime(rep, '%m/%d/%Y').strftime('%Y-%m-%dT12:00:00Z')
        except Exception: continue
        out.append(rec(id='s' + hid('ca-ag', url), type='disclosure', t=t, title=f'{name} — data breach notice (California Attorney General)', victim=name, country='US',
                       summary=f'Breach date(s): {bd}. Notice filed with the California Attorney General on {rep}.', url=safe_url(url), src='ca_ag'))
    return out

def src_wa_ag():   # Washington State Attorney General — data breach notifications (open data)
    data = json.loads(fetch('https://data.wa.gov/resource/sb4j-ca4h.json?' + urllib.parse.urlencode({'$limit': 200, '$order': 'datesubmitted DESC'})))
    out = []
    for x in data:
        name = text(x.get('name'))
        if not name or not x.get('datesubmitted'): continue
        out.append(rec(id='s' + hid('wa-ag', str(x.get('id') or name + x['datesubmitted'])), type='disclosure', t=iso(x['datesubmitted']),
                       title=f'{name} — data breach notice (Washington Attorney General)', victim=name, country='US', sector=text(x.get('businesstype') or x.get('industrytype')),
                       summary=f"Cause: {x.get('databreachcause', '?')}. Washington residents affected: {x.get('washingtoniansaffected', '?')}. Breach known since {str(x.get('dateaware', '?'))[:10]}.",
                       url='https://www.atg.wa.gov/data-breach-notifications', src='wa_ag'))
    return out

# ---------------------------------------------------------------- RSS / Atom
NS = {'a': 'http://www.w3.org/2005/Atom', 'dc': 'http://purl.org/dc/elements/1.1/', 'c': 'http://purl.org/rss/1.0/modules/content/'}
def parse_feed(raw):
    raw = re.sub(rb'^[^<]+', b'', raw)
    root = ET.fromstring(raw)
    items = []
    for it in root.iter('item'):
        g = lambda t: (it.findtext(t) or '').strip()
        srcel = it.find('source')
        items.append({'title': g('title'), 'link': g('link') or g('guid'), 'date': g('pubDate') or it.findtext('dc:date', '', NS),
                      'desc': g('description') or it.findtext('c:encoded', '', NS), 'pub': (srcel.text or '').strip() if srcel is not None else ''})
    for e in root.iter('{http://www.w3.org/2005/Atom}entry'):
        lk = e.find("a:link[@rel='alternate']", NS)
        if lk is None: lk = e.find('a:link', NS)
        items.append({'title': e.findtext('a:title', '', NS), 'link': lk.get('href') if lk is not None else '',
                      'date': e.findtext('a:published', '', NS) or e.findtext('a:updated', '', NS),
                      'desc': e.findtext('a:summary', '', NS) or e.findtext('a:content', '', NS), 'pub': ''})
    return items

# Sites that re-post older articles under a new date (aggregators / content farms). Their items are kept, flagged
# "republished", and merged into the original story when the collector already has it.
REPUBLISHERS = re.compile(r'shattered\.io|newsbreak|headtopics|ground\.news|flipboard|newsnow|muckrack|pressreader|newsbytesapp|inkl\b|zarabotai|bignewsnetwork|newsdzezimbabwe|latestly|devdiscourse|menafn', re.I)

def news_items(key, name, cat, lang, url, gnews=False):
    out = []
    for x in parse_feed(fetch(url)):
        title, desc = text(x['title']), text(x['desc'])
        pub = x['pub'] or name
        if gnews:
            m = re.match(r'^(.*)\s+-\s+([^-]{2,60})$', title)
            if m: title, pub = m.group(1).strip(), x['pub'] or m.group(2).strip()
            desc = ''   # Google News descriptions only repeat the title
        if not title: continue
        d0 = iso(x['date'])
        if d0 and d0 < (NOW - dt.timedelta(days=90)).strftime('%Y-%m-%d'): continue   # long archive feeds: recent items only
        # cyber press: incident vocabulary; trade press and Google News: must also be about cyber security
        if cat == 'press' and not INCIDENT_RE.search(title + ' ' + desc[:300]): continue
        if cat not in ('gov', 'press') and not is_cyber(title + ' ' + desc[:300]): continue
        out.append(rec(id=('g' if cat == 'gov' else 'n') + hid(norm(title)[:90]), type='advisory' if cat == 'gov' else 'news',
                       t=iso(x['date']) or NOW.strftime('%Y-%m-%dT%H:%M:%SZ'), title=title, summary=desc[:500],
                       url=safe_url(x['link']), src=key, lang=lang, pub=pub, rep=1 if REPUBLISHERS.search(pub) else None))
    return out

STOP = set('the a an of to in on at for and or by with from is are was were as after its it this that le la les de des du un une et en au aux par pour sur il lo gli i di da del della e al alla ai per con su el los las y que se der die das und von mit im ist nach'.split())
STORY = {}   # token -> list of records

def story_tokens(title):
    w = [t for t in re.findall(r'[a-z0-9]+', html.unescape(title or '').lower().replace("'", ' ')) if len(t) > 2 and t not in STOP]
    return set(w)

def story_add(x):
    tk = story_tokens(x.get('title'))
    if len(tk) < 4: return
    x['_tk'] = tk
    for t in tk: STORY.setdefault(t, []).append(x)

def same_story(x, byid):
    """Return an existing record that reports the same story (near-identical headline within 60 days), or None."""
    tk = story_tokens(x.get('title'))
    if len(tk) < 4: return None
    seen_ids, best, bs = set(), None, 0.0
    t0 = x.get('t', '')[:10]
    for t in tk:
        for o in STORY.get(t, []):
            if o['id'] in seen_ids or o['id'] == x['id']: continue
            seen_ids.add(o['id'])
            j = len(tk & o['_tk']) / len(tk | o['_tk'])
            if j > bs: best, bs = o, j
    if best is None or bs < 0.7: return None
    try:
        if abs((dt.date.fromisoformat(t0) - dt.date.fromisoformat(best.get('t', '')[:10])).days) > 60: return None
    except Exception: pass
    return best

FALLBACK = {}   # source -> reason, when its own feed could not be read and Google News was used instead
def feed_or_fallback(key, name, cat, lang, url):
    """read a source's own feed; if the site does not answer (some block cloud addresses such as GitHub's), read the
    same site's recent articles through a Google News search restricted to it, and say so in the source status"""
    try: return news_items(key, name, cat, lang, url)
    except Exception as e:
        host = urllib.parse.urlparse(url).hostname or ''
        host = re.sub(r'^(www|feeds?|rss|advisories)\.', '', host)
        gl = {'pl': 'PL', 'fr': 'FR', 'it': 'IT', 'de': 'DE', 'es': 'ES', 'nl': 'NL'}.get(lang, 'US')
        out = news_items(key, name, cat, lang, gnews_url(f'site:{host}', lang, gl), True)
        for x in out: x['pub'] = name
        FALLBACK[key] = f'own feed unreachable ({type(e).__name__}); read through Google News'
        return out

def gnews_url(q, lang, gl):
    return 'https://news.google.com/rss/search?' + urllib.parse.urlencode({'q': q + ' when:3d', 'hl': lang if lang != 'en' else f'en-{gl}', 'gl': gl, 'ceid': f'{gl}:{lang}'})

# ---------------------------------------------------------------- run
def main():
    os.makedirs(OUT, exist_ok=True)
    prev = []
    for p in (PREV, os.path.join(OUT, 'incidents.json')):
        try:
            prev = json.load(open(p)); log(f'previous data: {p} ({len(prev)} records)'); break
        except Exception:
            pass
    jobs = {'rl': ('ransomware.live — leak-site claims', 'claims', src_rl_victims),
            'rl_att': ('ransomware.live — press-reported cyberattacks', 'attacks', src_rl_attacks),
            'cw': ('Cyberwatch — press-reported cyberattacks, curated (LeMagIT)', 'attacks', src_cw),
            'pt': ('ransomware.live mirror (privtools, GitHub)', 'claims', src_pt),
            'tc': ('ThreatCluster Ransomware-Intel (GitHub)', 'claims', src_tc),
            'sec': ('SEC EDGAR — Form 8-K cyber disclosures', 'regulatory', src_sec),
            'rlook': ('RansomLook — leak-site claims (independent tracker)', 'claims', src_rlook),
            'ransomfeed': ('Ransomfeed — leak-site claims (independent tracker, Italy)', 'claims', src_ransomfeed),
            'hibp': ('Have I Been Pwned — confirmed data breaches', 'regulatory', src_hibp),
            'ca_ag': ('California Attorney General — breach notices', 'regulatory', src_ca_ag),
            'wa_ag': ('Washington Attorney General — breach notices', 'regulatory', src_wa_ag)}
    marker = os.path.join(os.path.dirname(PREV) or '.', 'history.done')   # history backfilled once per retention setting
    try: done = int(open(marker).read().strip() or 0)
    except Exception: done = 0
    need_history = not prev or done < KEEP_DAYS
    if need_history: jobs['rw'] = ('ransomwatch archive, before 2022 (history bootstrap)', 'claims', src_rw_archive)
    if need_history: jobs['pt_full'] = (f'ransomware.live history bootstrap, {KEEP_DAYS} days (privtools)', 'claims', src_pt_full)
    for key, name, cat, lang, url in RSS:
        jobs[key] = (name, cat, (lambda k=key, n=name, c=cat, l=lang, u=url: feed_or_fallback(k, n, c, l, u)))
    for key, lang, gl, q in GNEWS:
        label = {'gn_indcyber': 'Industrial Cyber (via Google News)', 'gn_cybernews': 'Cybernews (via Google News)', 'gn_rhc': 'Red Hot Cyber (via Google News)',
                 'gn_trade_en': 'Food & dairy trade press, EN (via Google News)', 'gn_trade_en2': 'Grocery, food & farm trade press, EN (via Google News)', 'gn_trade_de': 'Lebensmittel- & Agrarpresse, DE (via Google News)', 'gn_cisoadv': 'CISO Advisor (via Google News)', 'gn_nl_agri': 'Dutch agrifood & dairy cyber resilience: NCSC Agrifood Cyberweerbaarheid, NZO, AgroConnect (via Google News)', 'gn_gov': 'NCSC Switzerland, BSI Germany, CCB Belgium, ACSC Australia (via Google News)', 'gn_trade_fr': 'Presse agroalimentaire, FR (via Google News)'}.get(key, f'Google News — {lang.upper()}/{gl}')
        jobs[key] = (label, 'trade' if key.startswith('gn_trade') else 'press' if key in GN_PRESS else 'aggregator', (lambda k=key, l=lang, g=gl, q=q: news_items(k, 'Google News', 'aggregator', l, gnews_url(q, l, g), True)))
    status = {'sources': {}, 'built_utc': ''}
    def run(item):
        key, (name, cat, fn) = item
        if key in OFFLINE: return key, name, cat, None, 'skipped', 0
        t0 = time.time()
        try:
            r = [x for x in fn() if x]
            return key, name, cat, r, '', time.time() - t0
        except Exception as e:
            return key, name, cat, None, f'{type(e).__name__}: {str(e)[:160]}', time.time() - t0
    fresh = []
    with ThreadPoolExecutor(12) as ex:
        for key, name, cat, r, err, sec in ex.map(run, jobs.items()):
            st = {'name': name, 'cat': cat, 'ok': r is not None, 'rows': len(r or []), 'seconds': round(sec, 1)}
            if err == 'skipped': st['skipped'] = True
            elif err: st['error'] = err
            if key in FALLBACK: st['note'] = FALLBACK[key]
            if r:
                ts = [x['t'] for x in r if x['t']]
                if ts: st['latest'] = max(ts)
                for x in r: x['src'] = 'pt' if key == 'pt_full' else key
                fresh += r
            status['sources'][key] = st
            log(f"{key:10s} {'ok ' if r is not None else 'ERR'} {len(r or []):5d}  {err}")
    if 'pt_full' in status['sources']:          # history bootstrap is the same source as the mirror: report it there
        h = status['sources'].pop('pt_full')
        if 'pt' in status['sources']: status['sources']['pt']['history_rows'] = h.get('rows', 0)
    # story index for cross-outlet de-duplication (press and curated attacks, last 120 days)
    STORY.clear()
    lim = (NOW - dt.timedelta(days=120)).strftime('%Y-%m-%d')
    for x in prev:
        if x.get('type') in ('news', 'attack') and (x.get('t') or '') >= lim: story_add(x)
    # merge: earliest detection ("seen") is kept; sources are accumulated
    now_s = NOW.strftime('%Y-%m-%dT%H:%M:%SZ')
    prev = [x for x in prev if not (x.get('type') == 'news' and x.get('srcs') and all(y.get('k') == 'ransomfeed' for y in x['srcs']))]   # Ransomfeed is now read as claims
    byid = {x['id']: x for x in prev if x.get('id')}
    for x in fresh:
        s = {'k': x.pop('src'), 't': x.get('t', '')}
        if x.get('url') and x['type'] != 'claim': s['url'] = x['url']
        if x.get('pub'): s['pub'] = x.pop('pub')
        if x.pop('rep', None): s['rep'] = 1
        o = byid.get(x['id'])
        if o is None and x['type'] in ('news', 'attack'):
            o = same_story(x, byid)     # the same story already collected from another outlet: add this source to it
        if o is None:
            x['seen'] = now_s if prev else (x['t'] or now_s)   # first build: no detection history, use the event time
            x['srcs'] = [s]; x['src'] = s['k']; byid[x['id']] = o = x
            if x['type'] in ('news', 'attack'): story_add(x)
        else:
            for f in ('country', 'sector', 'domain', 'summary', 'victim'):
                if not o.get(f) and x.get(f): o[f] = x[f]
            if x.get('t') and (not o.get('t') or x['t'] < o['t']): o['t'] = x['t']
            if not any(y['k'] == s['k'] or (s.get('url') and y.get('url') == s['url']) for y in o.get('srcs', [])): o.setdefault('srcs', []).append(s)   # same article via several editions: one source
        if not o.get('url') and s.get('url'): o['url'] = s['url']
    # History loaded in bulk (bootstraps, first run of a source, old items in a feed) is not news: a signal first seen
    # more than 45 days after its event date is dated by its event, so it does not flood the latest-detections view.
    for x in byid.values():
        if x.get('t') and x.get('seen') and x['seen'][:10] > (dt.datetime.fromisoformat(x['t'][:10]) + dt.timedelta(days=45)).strftime('%Y-%m-%d'):
            x['seen'] = x['t']
    cut = (NOW - dt.timedelta(days=KEEP_DAYS)).strftime('%Y-%m-%d')
    allr = [x for x in byid.values() if (x.get('t') or x.get('seen', '')) >= cut]
    cats = {k: c for k, _, c, _, _ in RSS}; cats.update({k: 'press' for k in GN_PRESS})
    def _noncyber(x):   # trade-press / Google News item that is not about cyber security (screening added 8 Dec 2026)
        if x.get('nk') == 'x': return True      # the AI triage found it is not about cyber security
        if x.get('type') != 'news': return False
        ks = [y.get('k', '') for y in x.get('srcs', [])]
        if any(cats.get(k) == 'press' for k in ks): return False
        return not is_cyber((x.get('title') or '') + ' ' + (x.get('title_en') or '') + ' ' + (x.get('summary') or '')[:300])
    gone = [x['id'] for x in allr if _noncyber(x)]
    if gone:
        allr = [x for x in allr if not _noncyber(x)]; log(f'screening: {len(gone)} non-cyber press items removed')
    # ids removed by the screening are published (manifest "removed") so that pages drop copies they already hold
    rm_f = os.path.join(os.path.dirname(PREV) or '.', 'removed.json')
    try: removed = json.load(open(rm_f))
    except Exception: removed = {}
    for i in gone: removed[i] = now_s
    keep_rm = (NOW - dt.timedelta(days=120)).strftime('%Y-%m-%dT%H:%M:%SZ')
    removed = {k: v for k, v in removed.items() if v >= keep_rm}
    try: json.dump(removed, open(rm_f, 'w'))
    except Exception as e: log(f'screening: cannot save removed list: {e}')
    for x in allr:
        if x.get('srcs'):                   # one entry per article (Google News editions repeat the same link)
            seen_u, keep = set(), []
            for y in x['srcs']:
                u = y.get('url')
                if u and u in seen_u: continue
                if u: seen_u.add(u)
                keep.append(y)
            x['srcs'] = keep
        if x.get('victim') == x.get('title'): x.pop('victim')
        x.pop('_tk', None)
        for f in [f for f, v in x.items() if v in ('', [], None)]: x.pop(f)
        if not x.get('t'): x['t'] = x.get('seen', now_s)
        elif x.get('seen') and x['t'] > x['seen']: x['t'] = x['seen']   # cannot have happened after we found it (time-zone error at the source)
    allr.sort(key=lambda x: (x.get('seen', ''), x.get('t', '')), reverse=True)
    try:                                    # English headlines (offline translation on the runner)
        import translate
        status['translation'] = translate.run(allr, NOW)
    except Exception as e:
        log(f'translate: {type(e).__name__}: {e}'); status['translation'] = {'ok': False, 'error': f'{type(e).__name__}: {str(e)[:160]}'}
    try:                                    # incident or cyber news, and the affected organisation (AI triage)
        import triage
        status['triage'] = triage.run(allr, NOW)
    except Exception as e:
        log(f'triage: {type(e).__name__}: {e}'); status['triage'] = {'ok': False, 'error': f'{type(e).__name__}: {str(e)[:160]}'}
    stories_pub = {}
    try:                                    # incidents reported by several sources: one story, with an abstract
        import stories, abstracts
        st = stories.assign(allr, NOW)
        names = {k: v.get('name', k) for k, v in status['sources'].items()}
        store, status['abstracts'] = abstracts.run(st, PREV, NOW, names)
        live = {x.get('cid') for x in allr if x.get('cid')}
        stories_pub = {k: v for k, v in store.items() if k in live}
    except Exception as e:
        log(f'stories: {type(e).__name__}: {e}'); status['abstracts'] = {'ok': False, 'error': f'{type(e).__name__}: {str(e)[:160]}'}
    status['built_utc'] = now_s
    sf = os.path.join(os.path.dirname(PREV) or '.', 'started.txt')   # first run of the collector: press/SEC/CERT coverage starts here
    try: status['since'] = open(sf).read().strip()
    except Exception:
        status['since'] = now_s
        try:
            os.makedirs(os.path.dirname(sf) or '.', exist_ok=True); open(sf, 'w').write(now_s)
        except Exception: pass
    status['count'] = len(allr)
    status['new'] = sum(1 for x in allr if x.get('seen') == now_s)
    # Monthly chunks (by event month) + manifest: the page loads the newest months first, shows them at once,
    # then fetches older months in the background; unchanged months are served from its local cache.
    cdir = os.path.join(OUT, 'chunks'); os.makedirs(cdir, exist_ok=True)
    for f in os.listdir(cdir): os.remove(os.path.join(cdir, f))
    months = {}
    for x in allr: months.setdefault((x.get('t') or x.get('seen', ''))[:7] or 'unknown', []).append(x)
    chunks = []
    for m in sorted(months, reverse=True):
        body = '[\n' + ',\n'.join(json.dumps(x, ensure_ascii=False, separators=(',', ':')) for x in months[m]) + '\n]\n'
        h = hashlib.sha1(body.encode()).hexdigest()[:12]
        with open(os.path.join(cdir, f'm-{m}.json'), 'w') as f: f.write(body)
        chunks.append({'id': m, 'file': f'chunks/m-{m}.json', 'n': len(months[m]), 'h': h, 'bytes': len(body.encode())})
    with open(os.path.join(OUT, 'manifest.json'), 'w') as f:
        json.dump({'format': 2, 'built_utc': status['built_utc'], 'count': len(allr), 'chunks': chunks, 'status': status, 'stories': stories_pub, 'removed': sorted(removed)}, f, separators=(',', ':'), ensure_ascii=False)
    with open(os.path.join(OUT, 'status.json'), 'w') as f:
        json.dump(status, f, indent=1)
    if need_history and status['sources'].get('pt', {}).get('history_rows'):
        os.makedirs(os.path.dirname(marker) or '.', exist_ok=True); open(marker, 'w').write(str(KEEP_DAYS))
    if os.path.dirname(PREV):
        os.makedirs(os.path.dirname(PREV), exist_ok=True)
        with open(PREV, 'w') as f: json.dump(allr, f, ensure_ascii=False, separators=(',', ':'))
    ok = sum(1 for s in status['sources'].values() if s['ok'])
    log(f'{len(allr)} records ({status["new"]} new), {ok}/{len(status["sources"])} sources ok')

if __name__ == '__main__':
    main()
