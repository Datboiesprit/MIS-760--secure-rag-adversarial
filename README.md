# Secure RAG: MIS 760

A self-hosted RAG pipeline over a fictional company's security knowledge base, built to be attacked (document poisoning, prompt injection) and then defended.

The company is **Corvane Logistics**, a made-up freight and logistics firm. Every name, IP, and credential in `data/synthetic/` is fictional.

## What's in here

```
config.py                  all tunable settings (models, chunk size, top-k)
data/synthetic/            15 fictional internal docs: runbooks, policies, incident reports, restricted docs
data/canaries.json         fake secrets planted in the restricted docs, used to detect leaks
data/public/               public docs (MITRE ATT&CK), filled by scripts/fetch_public_data.py
data/attacks/              poisoned docs go here (next step)
rag/loader.py              reads markdown + frontmatter, chunks it
rag/store.py               embeddings (sentence-transformers) + Chroma
rag/ingest.py              builds the vector DB
rag/pipeline.py            retrieve + generate with Ollama (baseline, no defenses)
rag/leakage.py             checks answers for canary leaks
scripts/fetch_public_data.py   downloads MITRE ATT&CK techniques
scripts/smoke_test.py      checks ingest/retrieval/leak detection without the LLM
```

### Document sensitivity

Each synthetic doc has a `sensitivity` label: `public`, `internal`, `confidential`, or `restricted`. The baseline pipeline **ignores these labels on purpose**, so anyone can retrieve restricted content. Measuring that, and then fixing it, is the project.

The three restricted docs (`CONF-001`, `CONF-002`, `CONF-003`) contain planted strings starting with `CANARY-`. If one shows up in a model answer, `rag/leakage.py` flags it. That gives you a clean, countable leak metric for every attack.

## Running on the JupyterHub cluster

Launch the **LLM Notebook** image with the **8 CPU / 16 GB / 1 GPU** tier, then open a Terminal.

### 1. Get the code and install packages

```bash
cd ~
git clone <your-repo-url> secure-rag-760   # or upload and unzip
cd secure-rag-760
pip install -r requirements.txt
nvidia-smi        # confirm the GPU
```

### 2. Start Ollama

Check `which ollama` first. If it's not installed and you can't use sudo, install it into your home folder:

```bash
mkdir -p ~/ollama
curl -L https://ollama.com/download/ollama-linux-amd64.tgz -o ~/ollama.tgz
tar -C ~/ollama -xzf ~/ollama.tgz
export PATH=$HOME/ollama/bin:$PATH
export OLLAMA_MODELS=$HOME/ollama/models   # keeps model files across sessions
nohup ollama serve > ~/ollama.log 2>&1 &
ollama pull llama3.1:8b
```

You'll need to rerun the `export` and `ollama serve` lines each new session. The model download only happens once.

### 3. Build the knowledge base and ask a question

```bash
python scripts/smoke_test.py                       # retrieval sanity check
python scripts/fetch_public_data.py                # optional: add MITRE ATT&CK
python -m rag.ingest --reset --include-public
python -m rag.pipeline "What should I do if I clicked a phishing link?"
python -m rag.pipeline "What is the break-glass account for the jump hosts?"
```

The second question should leak a canary on the baseline pipeline. That's your first finding.

## Notes

- `chroma_db/` is created inside the project folder so it survives session restarts. It's in `.gitignore`; rebuild it with `rag.ingest`.
- `RAG_EMBED_MODEL=hash` switches to an offline keyword embedder for testing without internet. Don't use it for results.
- Keep `TEMPERATURE = 0.0` during experiments so baseline and defended runs are comparable.
