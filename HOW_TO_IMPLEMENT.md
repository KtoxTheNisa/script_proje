# How to Implement — Offline Multilingual Code Security Auditing System

**Gazi University** · **CENG367 (Scripting Languages)** & **CENG472 (Secure Coding)**  
**Instructor:** Asst. Prof. Dr. Uraz Yavanoğlu · **Group No:** 8  
**Team:** Nisanur Çelebi (`24118080069`) · Umida Salyyeva (`23118080411`) · Zülal Güneş (`23118080789`)  
**License:** [MIT License](LICENSE)

---

## Project Links & Assets

| Resource | Link / Location |
| :--- | :--- |
| **GitHub Repository** | https://github.com/KtoxTheNisa/script_proje |
| **Project Report (PDF)** | [Team8_CENG367_CENG472_Project_Report.pdf](Team8_CENG367_CENG472_Project_Report.pdf) |
| **Printable Setup Guide (PDF)** | [Team8_CENG367_CENG472_How_to_Implement.pdf](Team8_CENG367_CENG472_How_to_Implement.pdf) |
| **GGUF Weights (HuggingFace)** | https://huggingface.co/peachyogurt/kod-analiz-ft-v4-gguf |
| **GGUF Weights (Google Drive)** | https://drive.google.com/drive/folders/1R3ZeOWgMjpyU3OHlrDjVDCBnAz-Zfg7I |
| **Portable Submission Archive** | [`rag.zip`](rag.zip) (code, examples, tests, and pre-built 10,385-vector `vulndb/`) |

---

## Prerequisites

- **Python 3.10+** — only 4 runtime packages (`chromadb`, `ollama`, `numpy`, `flask`); **no PyTorch required**.
- **Ollama** — local model runtime bound to loopback (`127.0.0.1:11434`).
- **Disk & Hardware** — ~5.5 GB free disk for the two GGUF models; single 8 GB GPU recommended (CPU-only mode supported via `OLLAMA_NUM_GPU=0`).

---

## Step 1 — Get the Project & Install Dependencies

### Ubuntu WSL2 / Linux
```bash
git clone https://github.com/KtoxTheNisa/script_proje.git && cd script_proje
# Or extract the portable archive instead of cloning:
# unzip rag.zip -d script_proje && cd script_proje

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### Windows PowerShell
```powershell
git clone https://github.com/KtoxTheNisa/script_proje.git; Set-Location script_proje
# Or extract the portable archive instead of cloning:
# Expand-Archive .\rag.zip -DestinationPath .\script_proje -Force; Set-Location script_proje

python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

> **Air-gapped Python install:** `pip install --no-index --find-links ./wheels -r requirements.txt`

---

## Step 2 — Set Up Local Ollama & Register Models

1. **Start Ollama locally (loopback only, no cloud):**
   ```bash
   # Ubuntu WSL2 / Linux (install once: curl -fsSL https://ollama.com/install.sh | sh)
   export OLLAMA_HOST="127.0.0.1:11434"
   export OLLAMA_NO_CLOUD=1
   ollama serve &
   ```
   *(On Windows, install Ollama locally; `ortak.py` strictly restricts connections to loopback addresses.)*

2. **Download the two GGUF weight files into the project root** *(hosted externally due to GitHub's 100 MB file limit; also mirrored on Google Drive)*:
   ```bash
   curl -L -o kod-analiz-ft-v4_Q4_K_M.gguf \
     https://huggingface.co/peachyogurt/kod-analiz-ft-v4-gguf/resolve/main/kod-analiz-ft-v4_Q4_K_M.gguf

   curl -L -o Qwen3-Embedding-0.6B-Q8_0.gguf \
     https://huggingface.co/peachyogurt/kod-analiz-ft-v4-gguf/resolve/main/Qwen3-Embedding-0.6B-Q8_0.gguf
   ```

3. **Create the local Ollama models (100% offline from this point on):**
   ```bash
   ollama create kod-analiz-ft -f Modelfile.ft
   ollama create qwen3-emb-06b -f Modelfile.qwen3emb
   ollama list
   ```

> **Optional stock-model fallback (no GGUF download):** Run `ollama pull qwen2.5:7b` and `ollama pull qwen3-embedding:0.6b`, then set `LLM_MODEL=qwen2.5:7b` and `EMB_MODEL=qwen3-embedding:0.6b`.

---

## Step 3 — Hybrid RAG Vector Store (`vulndb/`)

The system uses **hybrid retrieval** combining L2-normalized dense embeddings (`0.70 × np.dot` via `qwen3-emb-06b`) and lexical Rich-BM25 scoring (`0.30`).

- **Ready to use:** `vulndb/` already includes **10,385** pre-embedded 1024-dimensional records (`vektorler.npz` + `kayitlar.json`). Verify with:
  ```bash
  python -c "from rag_motoru import VulnRAG; print(VulnRAG().vektorler.shape)"
  # Expected: (10385, 1024)
  ```
- **Re-embed from scratch (optional):** To rebuild the vector store locally from the 1,062-record core split in `veri_cokdilli.json` (comment stripping, batch size 48 via Ollama, L2 normalization, ChromaDB + `.npz` export):
  ```bash
  cp -r vulndb vulndb_backup_10385   # keep the 10,385-vector production store
  python vektor_kaydet.py
  ```

---

## Step 4 — Run the System

### Option A — Standalone Local Web UI (Recommended, No Docker)
```bash
python arayuz_servis.py
# Open http://127.0.0.1:8500
```
Includes 12 built-in examples across 11 languages, file upload, line-level evidence highlighting, patch suggestions, SQLite scan history, and Markdown/JSON export.

### Option B — Command-Line Single-File Audit (`demo.py`)
```bash
python demo.py ornek_kodlar/guvenli_sorgu.py       # bulgu_yok (Safe, no false positive)
python demo.py ornek_kodlar/komut_calistirma.py    # bulgu (CWE-78, Python AST B1 + Fixed Code)
python demo.py ornek_kodlar/sql_injection.php      # aday_ajan (CWE-89 + mysqli_prepare fix)
```

### Option C — OpenAI-Compatible API for Open WebUI (`rag_servis.py`)
```bash
# Ubuntu WSL2 / Linux
export RAG_API_KEY="your-local-secret-key"
bash baslat.sh
```
```powershell
# Windows PowerShell
$env:RAG_API_KEY = "your-local-secret-key"
.\baslat.bat
```
In Open WebUI (**Admin Panel → Settings → Connections → OpenAI API → `+`**), set the URL to `http://127.0.0.1:8000/v1` (or `http://host.docker.internal:8000/v1` with `RAG_HOST=0.0.0.0` when Open WebUI runs in Docker), paste `RAG_API_KEY`, and select model **`kod-analiz-rag`**.

---

## Step 5 — Quick Verification (No LLM Required, < 5 Seconds)

| Command | Expected Output |
| :--- | :--- |
| `python -m unittest -v test_agent.py` | `Ran 54 tests ... OK` (fail-closed guard, path sandbox, CORS/loopback, CWE-22 rules) |
| `python sizinti_kontrol.py` | 0 CVE, 0 MD5; max Jaccard vs `vulndb/`: test `0.462`, kor_test_32 `0.467`, examples `0.370` (`< 0.55`) |
| `python toplu_test.py rapor` | 120-case summary: Top-1 `84.2%`, Top-3 `91.7%`, Family-3 `92.5%`, Recall `102/102`, FPR `0/18` |
| `python rapor.py test` | Frozen 76-case hard split: Top-1 `75.0%`, Top-3 `86.8%`, Family-3 `88.2%` |

---

## Troubleshooting

- **HTTP 503 (`RAG_API_KEY` not configured):** `rag_servis.py` fails closed unless `RAG_API_KEY` is exported in the shell.
- **Docker Open WebUI cannot connect to port 8000:** Default bind address is `127.0.0.1`; set `RAG_HOST=0.0.0.0` and use `http://host.docker.internal:8000/v1`.
- **No GPU / low VRAM:** Export `OLLAMA_NUM_GPU=0` to run inference fully on CPU.
