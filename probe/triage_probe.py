"""One-off: quality and speed of the incident/news triage with Qwen3-4B on the runner."""
import json, os, sys, time
sys.path.insert(0, 'scripts'); os.environ.setdefault('IR_LLM_TR', 'llm-tr')
import translate, triage
I = json.load(open('probe/triage_in.json')); out = []
for x in I:
    t0 = time.time(); r = triage.ask(x['title'], x['summary'])
    out.append({'title': x['title'], 'res': r, 's': round(time.time() - t0, 2)}); print(r, x['title'][:80], flush=True)
json.dump(out, open('probe/results.json', 'w'), ensure_ascii=False, indent=1)
