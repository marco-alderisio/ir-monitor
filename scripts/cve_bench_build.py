"""Builds bench/cves40.json: the source text of 40 real CVEs (20 OT from CISA ICS advisories, 20 IT), frozen so the
benchmark is reproducible and the reference labels (bench/gold.json) refer to exactly what the model sees."""
import json, os, sys
sys.path.insert(0, os.path.dirname(__file__))
import cve_ai
OT = ['CVE-2026-126088','CVE-2026-59082','CVE-2026-64629','CVE-2026-112136','CVE-2026-63017','CVE-2026-10756','CVE-2026-8065','CVE-2024-8176',
      'CVE-2026-15952','CVE-2026-109812','CVE-2026-100730','CVE-2026-32645','CVE-2026-92817','CVE-2026-15688','CVE-2026-73807','CVE-2026-27872',
      'CVE-2026-84409','CVE-2026-63350','CVE-2026-84411','CVE-2026-62927']
IT = ['CVE-2026-81963','CVE-2026-98959','CVE-2026-76460','CVE-2026-104286','CVE-2026-123890','CVE-2026-125350','CVE-2026-86950','CVE-2026-85706',
      'CVE-2026-120189','CVE-2026-104935','CVE-2026-88771','CVE-2026-112917','CVE-2026-120017','CVE-2026-103409','CVE-2026-83548','CVE-2026-108142',
      'CVE-2026-117691','CVE-2026-95691','CVE-2026-119977','CVE-2026-118149']
ics = cve_ai.csaf_index(os.environ.get('CVE_AI_CACHE', 'cache-cve-ai'))
out = []
for grp, ids in (('OT', OT), ('IT', IT)):
    for cid in ids:
        rec = json.loads(cve_ai.get(cve_ai.cve_url(cid)))
        text, links = cve_ai.source_from_cve(rec, ics.get(cid, []))
        cpe = any(a.get('cpes') for c in [rec['containers'].get('cna', {})] + rec['containers'].get('adp', []) for a in (c.get('affected') or []))
        out.append({'id': cid, 'group': grp, 'has_cpe': cpe, 'links': links, 'source': text})
json.dump(out, open('bench/cves40.json', 'w'), indent=1, ensure_ascii=False)
print(len(out), 'with CPE:', sum(o['has_cpe'] for o in out))
