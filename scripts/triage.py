"""Triage of press items: cyber INCIDENT or cyber NEWS, and the affected organisation.

The Radar is about incidents (confirmed or suspected) at named organisations. Press feeds also carry general
cyber news (vulnerabilities, threat reports, policy, arrests, round-ups). Each press item is classified once by the
open-source model already used for headline translation (Qwen3-4B, offline on the runner):
  nk  = 'i' (incident) or 'n' (news)
  vic = the affected organisation, as commonly named (used to group all reports of one incident)
Leak-site claims, breach notices and curated attack reports are incidents by nature and are not sent to the model.
Items not yet classified are treated as incidents by the page (previous behaviour) until the model has seen them.
"""
import json, os, re, sys, time
import translate

BUDGET = float(os.environ.get('IR_TRIAGE_BUDGET', '180'))
DAYS = 120
MODEL = 'qwen3-4b'
SYS = ("You triage cybersecurity press items for an incident watch. Answer with JSON only: "
       '{"kind": "incident" or "news" or "other", "victim": "<organisation>"}.\n'
       "kind = incident when the item is about a specific cyberattack, ransomware or extortion claim, data breach or leak, "
       "intrusion or suspected cyber incident at a named organisation, confirmed or suspected, including follow-up reports "
       "on that incident (impact, recovery, data published, investigation, lawsuits about it).\n"
       "kind = news for everything else: vulnerabilities and patches, threat or trend reports, policy, regulation, arrests, "
       "products, advice, and round-ups listing several unrelated incidents.\n"
       "kind = other when the item is not about cyber security at all (farming, food safety, business or market news).\n"
       "Rules: an attack campaign or vulnerability exploitation with no named victim organisation is news; an outage stated not to "
       "be a cyberattack is news; a report about how a rival or customer copes with another company's incident is about that "
       "other company. victim = the organisation that suffered the incident (not companies affected indirectly, not the software "
       "vendor whose product was exploited), as commonly written (no legal suffix, no country), or \"\" if none.")
VERSION = 3   # bump to re-triage every item after a prompt change

def log(*a): print(*a, file=sys.stderr, flush=True)

def ask(title, summary):
    m = translate.llm()
    if not m: return None
    user = f"Headline: {title}" + (f"\nSummary: {summary[:300]}" if summary else '')
    r = m.create_chat_completion(messages=[{'role': 'system', 'content': SYS}, {'role': 'user', 'content': user}],
                                 temperature=0, max_tokens=60)
    s = r['choices'][0]['message']['content'] or ''
    j = re.search(r'\{.*\}', s, re.S)
    if not j: return None
    try: d = json.loads(j.group(0))
    except Exception: return None
    k = str(d.get('kind', '')).lower()
    if k not in ('incident', 'news', 'other'): return None
    v = str(d.get('victim') or '').strip()[:80]
    return {'incident': 'i', 'news': 'n', 'other': 'x'}[k], v

def run(records, now):
    import datetime as dt
    lim = (now - dt.timedelta(days=DAYS)).strftime('%Y-%m-%d')
    todo = [x for x in records if x.get('type') == 'news' and x.get('nkv') != VERSION and (x.get('seen') or x.get('t') or '') >= lim]
    todo.sort(key=lambda x: x.get('seen') or '', reverse=True)          # newest first; the backlog follows over the next cycles
    t0 = time.time(); n = {'i': 0, 'n': 0, 'x': 0}; err = None
    for x in todo:
        if time.time() - t0 > BUDGET: break
        try: res = ask(x.get('title_en') or x.get('title', ''), x.get('summary') or '')
        except Exception as e: err = f'{type(e).__name__}: {str(e)[:120]}'; res = None
        if res is None:
            if not translate.llm(): break                               # no model on this run
            continue
        x['nk'], vic = res; x['nkv'] = VERSION
        if vic: x['vic'] = vic
        else: x.pop('vic', None)
        n[res[0]] += 1
    info = {'ok': err is None, 'incidents': n['i'], 'news': n['n'], 'not_cyber': n['x'], 'pending': max(0, len(todo) - n['i'] - n['n'] - n['x']), 'seconds': round(time.time() - t0, 1)}
    if err: info['error'] = err
    log(f"triage: {n['i']} incidents, {n['n']} news, {info['pending']} pending")
    return info
