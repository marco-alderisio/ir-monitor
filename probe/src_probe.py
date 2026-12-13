"""One-off: reachability and speed of candidate sources from the GitHub runner."""
import json, time, urllib.request, sys
sys.path.insert(0, 'scripts'); import build
URLS = {
 'niebezp': 'https://niebezpiecznik.pl/feed/',
 'niebezp_www': 'https://www.niebezpiecznik.pl/feed/',
 'ncsc_nl_news': 'https://feeds.ncsc.nl/nieuws.rss',
 'ncsc_uk': 'https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml',
 'foodag_isac': 'https://www.foodandag-isac.org/feed',
 'foodag_isac2': 'https://www.foodandag-isac.org/news-1?format=rss',
 'enisa': 'https://www.enisa.europa.eu/media/news-items/news-wires/RSS',
 'enisa2': 'https://www.enisa.europa.eu/rss.xml',
 'itnews_au': 'https://www.itnews.com.au/RSS/rss.ashx',
 'edairy': 'https://en.edairynews.com/feed/',
 'agriland': 'https://www.agriland.ie/feed/',
 'agroconnect': 'https://www.agroconnect.nl/',
 'ncsc_ie': 'https://www.ncsc.gov.ie/rss.xml',
 'certeu': 'https://cert.europa.eu/publications/security-advisories/rss',
 'dtc_nl': 'https://www.digitaltrustcenter.nl/rss.xml',
 'infoage_au': 'https://ia.acs.org.au/rss.xml',
}
out = {}
for k, u in URLS.items():
    for ua in ('build', 'browser'):
        h = {'User-Agent': build.UA if ua == 'build' else 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36', 'Accept': '*/*'}
        t0 = time.time()
        try:
            with urllib.request.urlopen(urllib.request.Request(u, headers=h), timeout=30) as r:
                b = r.read(); res = {'status': r.status, 'bytes': len(b), 'items': b.count(b'<item') + b.count(b'<entry'), 'ctype': r.headers.get('content-type', '')}
        except Exception as e:
            res = {'error': f'{type(e).__name__}: {str(e)[:120]}'}
        res['s'] = round(time.time() - t0, 1); out[f'{k}|{ua}'] = res; print(k, ua, res, flush=True)
json.dump(out, open('probe/results.json', 'w'), indent=1)
