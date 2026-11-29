"""One-off benchmark: incident abstracts from several reports with small open models on the GitHub runner (CPU)."""
import json, os, time, glob
from huggingface_hub import list_repo_files, hf_hub_download
from llama_cpp import Llama

MODELS = [('Qwen3-4B-Instruct-2507 (Apache 2.0)', 'unsloth/Qwen3-4B-Instruct-2507-GGUF'),
          ('Phi-4-mini-instruct (MIT)', 'bartowski/microsoft_Phi-4-mini-instruct-GGUF'),
          ('Llama-3.2-3B-Instruct (Llama licence)', 'bartowski/Llama-3.2-3B-Instruct-GGUF'),
          ('Gemma-3-4B-it (Gemma terms)', 'unsloth/gemma-3-4b-it-GGUF')]
SYS = ("You write incident abstracts for a corporate cybersecurity digest. Use ONLY facts stated in the reports below; "
       "never add facts, numbers, attribution or impact that no report states. Reports may be in other languages: write in English. "
       "Write 2 to 3 sentences, at most 70 words: who was affected, what happened and when, the impact, and the attacker only if a report names one. "
       "If reports disagree, say so briefly. No preamble, no bullet points.")
def prompt(c):
    L = []
    for i, s in enumerate(c['sources'], 1):
        L.append(f"[{i}] {s['date'][:10]} · {s['outlet']} · {s['type']}" + (f" · claimed by {s['actor']}" if s['actor'] else ''))
        L.append(f"Headline: {s['title']}" + (f"  (English: {s['title_en']})" if s['title_en'] and s['title_en'] != s['title'] else ''))
        if s['summary']: L.append(f"Summary: {s['summary']}")
    return f"{len(c['sources'])} reports about one incident:\n\n" + '\n'.join(L) + "\n\nWrite the abstract."
C = json.load(open('probe/clusters.json'))
out = {'runner': os.cpu_count(), 'models': []}
for name, repo in MODELS:
    m = {'name': name, 'repo': repo, 'results': []}
    try:
        f = next(x for x in list_repo_files(repo) if x.endswith('.gguf') and 'Q4_K_M' in x)
        t0 = time.time(); path = hf_hub_download(repo, f); m['file'] = f; m['download_s'] = round(time.time() - t0)
        m['size_mb'] = os.path.getsize(path) // 1048576
        t0 = time.time(); llm = Llama(model_path=path, n_ctx=4096, n_threads=os.cpu_count(), verbose=False); m['load_s'] = round(time.time() - t0, 1)
        for c in C:
            t0 = time.time()
            r = llm.create_chat_completion(messages=[{'role': 'system', 'content': SYS}, {'role': 'user', 'content': prompt(c)}],
                                           temperature=0.1, max_tokens=180)
            u = r.get('usage', {})
            m['results'].append({'cluster': c['name'], 'abstract': r['choices'][0]['message']['content'].strip(), 'seconds': round(time.time() - t0, 1),
                                 'prompt_tokens': u.get('prompt_tokens'), 'completion_tokens': u.get('completion_tokens')})
            print(name, c['name'], m['results'][-1]['seconds'], flush=True)
        del llm
    except Exception as e:
        m['error'] = f'{type(e).__name__}: {e}'
    out['models'].append(m)
    json.dump(out, open('probe/results.json', 'w'), indent=1, ensure_ascii=False)
