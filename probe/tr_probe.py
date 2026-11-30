"""One-off benchmark: headline translation with small open models on the GitHub runner (CPU)."""
import json, os, time
from huggingface_hub import list_repo_files, hf_hub_download
from llama_cpp import Llama
MODELS = [('Phi-4-mini-instruct', 'bartowski/microsoft_Phi-4-mini-instruct-GGUF'),
          ('Qwen3-4B-Instruct-2507', 'unsloth/Qwen3-4B-Instruct-2507-GGUF'),
          ('Gemma-3-4B-it', 'unsloth/gemma-3-4b-it-GGUF')]
SYS = ("Translate the news headline into English. Keep the exact meaning, names and numbers; do not add or explain anything. "
       "Reply with the English headline only.")
H = json.load(open('probe/headlines.json'))
out = {'models': []}
for name, repo in MODELS:
    m = {'name': name, 'rows': []}
    try:
        f = next(x for x in list_repo_files(repo) if x.endswith('.gguf') and 'Q4_K_M' in x)
        llm = Llama(model_path=hf_hub_download(repo, f), n_ctx=1024, n_threads=os.cpu_count(), verbose=False)
        for h in H:
            t0 = time.time()
            r = llm.create_chat_completion(messages=[{'role': 'system', 'content': SYS}, {'role': 'user', 'content': h['src']}], temperature=0, max_tokens=80)
            m['rows'].append({'en': r['choices'][0]['message']['content'].strip().strip('"'), 's': round(time.time() - t0, 2)})
        del llm
    except Exception as e: m['error'] = f'{type(e).__name__}: {e}'
    out['models'].append(m); json.dump(out, open('probe/results.json', 'w'), ensure_ascii=False, indent=1)
