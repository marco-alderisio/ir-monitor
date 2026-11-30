"""English headlines for non-English signals, translated on the collector (GitHub runner), offline.

Engine: Argos Translate models (open source, CTranslate2 + SentencePiece or BPE), run locally on the runner. Nothing is
sent to a translation service. Each headline is translated once; the result is stored in the record
("title_en", with "tl" = source language) and carried over by the history merge.

Models are downloaded once per language into $IR_MODELS (kept in the GitHub Actions cache).
If the engine or a model is not available, headlines are left as they are (the page then falls back to
the translator built into Chrome, when present).
"""
import io, json, os, re, sys, time, urllib.request, zipfile

MODELS = os.environ.get('IR_MODELS', 'models')
GATEWAY = 'https://ipfs.io/ipfs/'
INDEX = 'https://raw.githubusercontent.com/argosopentech/argospm-index/main/index.json'
LANGS = ['fr', 'it', 'es', 'pt', 'de', 'nl', 'pl', 'id', 'tr', 'ar', 'ja', 'ko', 'zh', 'ru', 'uk', 'cs', 'sk', 'sl',
         'ro', 'hu', 'el', 'sv', 'da', 'nb', 'fi', 'he', 'vi', 'th', 'hi', 'ms', 'bg', 'ca', 'lt', 'lv', 'et', 'hr']
# models kept in the Actions cache (the others are fetched when a headline needs them)
CORE = ['fr', 'it', 'es', 'pt', 'de', 'nl', 'pl', 'id', 'tr', 'ja', 'zh', 'ko', 'ru', 'uk', 'el', 'ro', 'hu', 'cs', 'sv', 'nb', 'da', 'ar', 'hi']
ALIAS = {'no': 'nb', 'nn': 'nb', 'pt-br': 'pt', 'zh-cn': 'zh', 'zh-tw': 'zh', 'iw': 'he'}
# outlets that publish in one language only: their language is taken as declared
ONE_LANG = re.compile(r'^(gn_|lmi|zataz|lemagit|cs360|heise|unaaldia|securitynl|sekurak|niebezp|cisoadv|acn|incibe|certfr|certpl|ncsc_nl)')
EN_WORDS = re.compile(r'\b(the|of|after|for|to|and|with|by|from|says|hit|hits|breach|attack|hackers?)\b', re.I)
TYPES = ('news', 'attack', 'advisory')
MAX_PER_RUN = int(os.environ.get('IR_TR_MAX', '1500'))
DAYS = 120

def log(*a): print(*a, file=sys.stderr, flush=True)

_engine = {}
ERRORS = {}
UA = {'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) ir-monitor-collector/1.0'}

def _get(url, timeout):
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=timeout) as r: return r.read()
_det = None

def detector():
    global _det
    if _det is None:
        from langid.langid import LanguageIdentifier, model
        _det = LanguageIdentifier.from_modelstring(model, norm_probs=True)
        _det.set_languages(['en'] + [l for l in LANGS if l != 'nb'] + ['no'])
    return _det

def lang_of(x):
    """language of a headline: declared by a one-language outlet, otherwise detected (confidently)"""
    srcs = [s.get('k', '') for s in x.get('srcs', [])] or [x.get('src', '')]
    decl = (x.get('lang') or '').lower()
    decl = ALIAS.get(decl, decl[:2])
    if decl and any(ONE_LANG.match(k) for k in srcs): return decl
    if decl == 'en': return 'en'                # English outlets publish in English (detectors misread short titles)
    if len(EN_WORDS.findall(x['title'])) >= 2: return 'en'
    l, p = detector().classify(x['title'])
    l = ALIAS.get(l, l)
    return l if l != 'en' and p >= 0.9 else 'en'

def _index():
    return json.loads(_get(INDEX, 60))

def ensure_models(langs):
    """download the missing language models (once; the folder is cached between runs)"""
    os.makedirs(MODELS, exist_ok=True)
    miss = [l for l in langs if not os.path.isdir(os.path.join(MODELS, l))]
    if not miss: return
    try: idx = {p['from_code']: p for p in _index() if p.get('to_code') == 'en'}
    except Exception as e:
        ERRORS['index'] = f'{type(e).__name__}: {str(e)[:120]}'; log(f'translate: index failed: {e}'); return
    for l in miss:
        p = idx.get(l)
        if not p: log(f'translate: no model for {l}'); continue
        urls = [u for u in p['links'] if u.startswith('http')] + [GATEWAY + u[7:] for u in p['links'] if u.startswith('ipfs://')]
        try:
            t0 = time.time(); data = None
            for url in urls:
                try: data = _get(url, 300); break
                except Exception as e: ERRORS[l] = f'{url.split("/")[2]}: {type(e).__name__}: {str(e)[:100]}'
            if data is None: raise RuntimeError(ERRORS.get(l, 'no link'))
            tmp = os.path.join(MODELS, f'.{l}')
            zipfile.ZipFile(io.BytesIO(data)).extractall(tmp)
            os.replace(tmp, os.path.join(MODELS, l))
            ERRORS.pop(l, None)
            log(f'translate: model {l} {len(data) // 1048576} MB in {time.time() - t0:.0f}s')
        except Exception as e:
            log(f'translate: model {l} failed: {type(e).__name__}: {e}')

def engine(l):
    if l in _engine: return _engine[l]
    _engine[l] = None
    root = os.path.join(MODELS, l)
    if not os.path.isdir(root): return None
    sp = bpe = mdir = None
    for d, _, files in os.walk(root):
        if 'sentencepiece.model' in files: sp = os.path.join(d, 'sentencepiece.model')
        if 'bpe.model' in files: bpe = os.path.join(d, 'bpe.model')
        if 'model.bin' in files: mdir = d
    if not ((sp or bpe) and mdir):
        ERRORS[l] = 'layout: ' + ','.join(sorted({f for _, _, fs in os.walk(root) for f in fs})[:12]); log(f'translate: model {l} has an unsupported layout'); return None
    import ctranslate2
    tr = ctranslate2.Translator(mdir, device='cpu', compute_type='int8', inter_threads=2, intra_threads=2)
    if sp:
        import sentencepiece
        tok = SPTok(sentencepiece.SentencePieceProcessor(model_file=sp))
    else:
        tok = BPETok(bpe, l)
    _engine[l] = (tr, tok)
    return _engine[l]

class SPTok:          # SentencePiece models
    def __init__(self, sp): self.sp = sp
    def encode(self, t): return self.sp.encode(t, out_type=str)
    def decode(self, toks): return self.sp.decode(toks).replace('\u2581', ' ').strip()

class BPETok:         # older models: Moses tokenisation + BPE codes (as in Argos Translate)
    def __init__(self, path, lang):
        import codecs
        from sacremoses import MosesTokenizer, MosesDetokenizer, MosesPunctNormalizer
        from subword_nmt.apply_bpe import BPE
        self.norm, self.tok, self.detok = MosesPunctNormalizer(lang=lang), MosesTokenizer(lang=lang), MosesDetokenizer(lang='en')
        self.bpe = BPE(codecs.open(path, encoding='utf-8'), merges=-1, separator='@@')
    def encode(self, t):
        return self.bpe.segment_tokens(self.tok.tokenize(self.norm.normalize(t), escape=False))
    def decode(self, toks):
        return self.detok.detokenize(' '.join(toks).replace('@@ ', '').replace('@@', '').split())

def translate_batch(l, titles):
    e = engine(l)
    if not e: return [None] * len(titles)
    tr, tok = e
    toks = [tok.encode(t) for t in titles]
    res = tr.translate_batch(toks, beam_size=4, max_decoding_length=256, max_batch_size=32)
    out = []
    for r in res:
        s = tok.decode(r.hypotheses[0]).strip()
        out.append(s or None)
    return out

# ---- primary engine: Qwen3-4B-Instruct (Apache 2.0) run with llama.cpp on the runner; Argos is the fallback.
# Chosen after a benchmark on 43 real headlines in 12 languages (fewest meaning errors; Argos reversed meanings).
LLM_DIR = os.environ.get('IR_LLM_TR', 'llm-tr')
LLM_REPO, LLM_NAME = 'unsloth/Qwen3-4B-Instruct-2507-GGUF', 'qwen3-4b'
LLM_BUDGET = float(os.environ.get('IR_TR_BUDGET', '240'))
LLM_SYS = ("Translate the news headline into English. Keep the exact meaning, names and numbers; do not add or explain anything. "
           "Reply with the English headline only.")
_llm = None
def llm_path():
    if os.path.isdir(LLM_DIR):
        for f in os.listdir(LLM_DIR):
            if f.endswith('.gguf'): return os.path.join(LLM_DIR, f)
    return None
def fetch_llm():
    if llm_path(): return llm_path()
    from huggingface_hub import list_repo_files, hf_hub_download
    f = next(x for x in list_repo_files(LLM_REPO) if x.endswith('.gguf') and 'Q4_K_M' in x)
    os.makedirs(LLM_DIR, exist_ok=True)
    return hf_hub_download(LLM_REPO, f, local_dir=LLM_DIR)
def llm():
    global _llm
    if _llm is None:
        _llm = False
        try:
            from llama_cpp import Llama
            _llm = Llama(model_path=fetch_llm(), n_ctx=1024, n_threads=os.cpu_count() or 4, verbose=False)
        except Exception as e:
            ERRORS['llm'] = f'{type(e).__name__}: {str(e)[:120]}'; log(f'translate: LLM unavailable: {e}')
    return _llm or None
def llm_translate(title):
    m = llm()
    if not m: return None
    r = m.create_chat_completion(messages=[{'role': 'system', 'content': LLM_SYS}, {'role': 'user', 'content': title}], temperature=0, max_tokens=90)
    out = (r['choices'][0]['message']['content'] or '').strip().split('\n')[0].strip().strip('"“”')
    return out if out and len(out) < 3 * len(title) + 40 else None

def run(records, now):
    """add title_en/tl to the recent non-English headlines that do not have one yet"""
    try:
        import ctranslate2, sentencepiece, langid  # noqa: F401
    except Exception as e:
        log(f'translate: engine not installed ({e}); skipped'); return {'ok': False, 'error': 'engine not installed'}
    t0 = time.time()
    lim = (now - __import__('datetime').timedelta(days=DAYS)).strftime('%Y-%m-%d')
    todo = {}
    for x in records:
        if x.get('type') not in TYPES or not x.get('title'): continue
        if x.get('tl') == 'en' or (x.get('tl') and x.get('tm') == LLM_NAME): continue   # done; titles do not change after collection
        if (x.get('seen') or x.get('t') or '') < lim: continue
        if x.get('tl') and x.get('title_en'): todo.setdefault(x['tl'], []).append(x); continue   # Argos result: improve with the LLM
        try: l = lang_of(x)
        except Exception: continue
        if l == 'en' or l not in LANGS:
            x['tl'] = 'en'; continue
        todo.setdefault(l, []).append(x)
    # newest first, capped per run (a large backlog is spread over a few cycles)
    flat = sorted((x for v in todo.values() for x in v), key=lambda x: (0 if not x.get('title_en') else 1, '~' if not x.get('seen') else ''.join(chr(255 - ord(c)) for c in x['seen'])))[:MAX_PER_RUN]   # untranslated first, then newest first
    keep = {id(x) for x in flat}
    todo = {l: [x for x in v if id(x) in keep] for l, v in todo.items()}
    todo = {l: v for l, v in todo.items() if v}
    n = 0; by = {}
    # 1) LLM, newest first, within the time budget
    t1 = time.time()
    for x in flat:
        if time.time() - t1 > LLM_BUDGET: break
        try: en = llm_translate(x['title'])
        except Exception as e: ERRORS['llm'] = f'{type(e).__name__}: {str(e)[:120]}'; en = None
        if not en and not llm(): break      # no LLM on this run: Argos below
        if en:
            l = x.get('tl') or next((k for k, v in todo.items() if any(y is x for y in v)), '')
            x['title_en'] = en; x['tl'] = l; x['tm'] = LLM_NAME; n += 1; by[l] = by.get(l, 0) + 1
    # 2) Argos for whatever is still untranslated (fallback)
    todo = {l: [x for x in v if not x.get('title_en')] for l, v in todo.items()}
    todo = {l: v for l, v in todo.items() if v}
    ensure_models(list(todo))
    for l, xs in todo.items():
        try: outs = translate_batch(l, [x['title'] for x in xs])
        except Exception as e:
            ERRORS[l] = f'{type(e).__name__}: {str(e)[:120]}'; log(f'translate: {l} failed: {type(e).__name__}: {e}'); continue
        for x, en in zip(xs, outs):
            if not en: continue
            x['title_en'] = en; x['tl'] = l; x['tm'] = 'argos'; n += 1
        by[l] = len(xs)
    sec = time.time() - t0
    log(f'translate: {n} headlines in {sec:.0f}s ' + ' '.join(f'{k}:{v}' for k, v in sorted(by.items())))
    out = {'ok': True, 'rows': n, 'seconds': round(sec, 1), 'langs': by}
    if ERRORS: out['errors'] = dict(list(ERRORS.items())[:12])
    return out
