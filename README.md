# Multilingual Offline Code Security Auditing System (Agentic AI + Hybrid RAG + QLoRA + MITRE CWE Arbiter)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

## Project & Team Information

| Field | Details |
| :--- | :--- |
| **University & Courses** | Gazi University — **CENG367 (Scripting Languages)** & **CENG472 (Secure Coding)** |
| **Instructor** | Asst. Prof. Dr. Uraz Yavanoğlu |
| **Group No** | 8 |
| **Team Members** | **Nisanur Çelebi** (`24118080069`, CENG367) · **Umida Salyyeva** (`23118080411`, CENG367) · **Zülal Güneş** (`23118080789`, CENG472) |
| **GitHub Repository** | **[https://github.com/KtoxTheNisa/script_proje](https://github.com/KtoxTheNisa/script_proje)** |
| **Project Report (PDF)** | **[Team8_CENG367_CENG472_Project_Report.pdf](Team8_CENG367_CENG472_Project_Report.pdf)** *(34-page full technical report, leakage audit, and evaluation)* |
| **Setup & RAG Embedding Guide** | **[HOW_TO_IMPLEMENT.md](HOW_TO_IMPLEMENT.md)** · **[Team8_CENG367_CENG472_How_to_Implement.pdf](Team8_CENG367_CENG472_How_to_Implement.pdf)** *(concise Ollama, WSL2 & Windows setup guide)* |
| **Submission Archive** | [`rag.zip`](rag.zip) *(source code, portable 10,385-vector `vulndb/`, `ornek_kodlar/`, `openwebui_kb/`, report & guide)* |
| **Fine-Tuned Model Weights (GGUF)** | **[HuggingFace (`peachyogurt/kod-analiz-ft-v4-gguf`)](https://huggingface.co/peachyogurt/kod-analiz-ft-v4-gguf)** · **[Google Drive Mirror](https://drive.google.com/drive/folders/1R3ZeOWgMjpyU3OHlrDjVDCBnAz-Zfg7I)** *(hosted externally due to GitHub's 100 MB limit; imported 100% offline via `ollama create`)* |
| **License** | **[MIT License](LICENSE)** |

---

A fully local, offline static code security auditing system built on **Agentic AI + Hybrid RAG + QLoRA** that inspects source files, grounds vulnerability findings/candidates in verified source lines, and proposes patched code (`Fixed Code`). The knowledge base covers **23 canonical MITRE CWE classes**.

Without using code-specialized (coder/codex) models, the system combines a general-purpose **`Qwen2.5-7B-Instruct`** base fine-tuned via **two-stage experience-replay QLoRA (`FT-v4`)** into local **`kod-analiz-ft`**, a general multilingual **`qwen3-emb-06b`** (`Qwen3-Embedding-0.6B`, 32K context) embedding model, **`vulndb/`** (**10,385** clean vulnerability-fix vectors — ChromaDB + portable `vektorler.npz`), code-aware **`np.dot` + `Rich-BM25` hybrid retrieval** (`hybrid_w=0.30`, `knn_k=13`, inverse class-frequency prior `prior_pow=0.45`), and a **Comparative MITRE CWE Arbiter** powered by the same local model whenever top-1 predictors disagree. No PyTorch or external cloud API is required at runtime.

Supported 11 programming languages: **Python, PHP, JavaScript, TypeScript, Ruby, Java, Go, C#, Shell, C, C++**. Deterministic AST call verification is currently implemented for Python.

---

## 1. Offline Setup & Model Registration

The default production models are **`kod-analiz-ft`** (`Qwen2.5-7B-Instruct` QLoRA `FT-v4` `Q4_K_M`, `4.36 GB`) and **`qwen3-emb-06b`** (`Qwen3-Embedding-0.6B-Q8_0`, `610 MB`), backed by the pre-built **`vulndb/`** (`10,385` clean vectors) knowledge base included in this repository.

Due to GitHub's 100 MB single-file limit, both `.gguf` weights are mirrored for a one-time download on **HuggingFace** and **Google Drive**:
- **HuggingFace:** https://huggingface.co/peachyogurt/kod-analiz-ft-v4-gguf
  - [`kod-analiz-ft-v4_Q4_K_M.gguf`](https://huggingface.co/peachyogurt/kod-analiz-ft-v4-gguf/resolve/main/kod-analiz-ft-v4_Q4_K_M.gguf) (`4.36 GB`)
  - [`Qwen3-Embedding-0.6B-Q8_0.gguf`](https://huggingface.co/peachyogurt/kod-analiz-ft-v4-gguf/resolve/main/Qwen3-Embedding-0.6B-Q8_0.gguf) (`610 MB`)
- **Google Drive Mirror:** https://drive.google.com/drive/folders/1R3ZeOWgMjpyU3OHlrDjVDCBnAz-Zfg7I

```bash
# 0) Download both GGUF files once into the project root (or copy from Google Drive / USB):
curl -L -o kod-analiz-ft-v4_Q4_K_M.gguf https://huggingface.co/peachyogurt/kod-analiz-ft-v4-gguf/resolve/main/kod-analiz-ft-v4_Q4_K_M.gguf
curl -L -o Qwen3-Embedding-0.6B-Q8_0.gguf https://huggingface.co/peachyogurt/kod-analiz-ft-v4-gguf/resolve/main/Qwen3-Embedding-0.6B-Q8_0.gguf

# You can disconnect from the internet completely from this point on (100% offline):
# 1) Fine-tuned LLM (Qwen2.5-7B-Instruct QLoRA FT-v4 Q4_K_M)
ollama create kod-analiz-ft -f Modelfile.ft

# 2) Multilingual embedding model (Qwen3-Embedding-0.6B-Q8_0.gguf)
ollama create qwen3-emb-06b -f Modelfile.qwen3emb
```

*(Optional: to test with stock base models instead, set `LLM_MODEL=qwen2.5:7b` and `EMB_MODEL=mxbai-embed-large`; note that the bundled `vulndb/` index uses 1024-dimensional `qwen3-emb-06b` vectors.)*

Verify that both `kod-analiz-ft` and `qwen3-emb-06b` appear under `ollama list`. For air-gapped Python installation, use `python -m pip install --no-index --find-links <wheels_dir> -r requirements.txt`. The Ollama client (`ortak.py`) defaults to `127.0.0.1:11434` and strictly accepts loopback addresses only; set `OLLAMA_NO_CLOUD=1` on Ollama builds with cloud features, and set `OLLAMA_NUM_GPU=0` for CPU-only execution.

---

## 2. Running the System (Web UI & Open WebUI + Ollama Options)

### Option A (Recommended): Standalone Local Web Interface (`arayuz_servis.py`)
A self-contained Flask + HTML/CSS/JS browser interface requiring no Docker or external web assets (12 built-in demo files across 11 languages, file upload, structured analysis summary, line-level evidence highlighting, one-click `Fixed Code` re-verification, retrieved `vulndb/` patch inspector, Markdown/JSON export, and local SQLite scan history):

```bash
python arayuz_servis.py
# Open in browser: http://127.0.0.1:8500
```

### Option B: OpenAI-Compatible Flask API for Open WebUI (`rag_servis.py`)

For each audit, `qwen3-emb-06b` + pure-Python/NumPy **code-aware `Rich-BM25`** (camelCase/snake_case sub-tokens + API call bigrams) hybrid scoring (`0.70 × np.dot + 0.30 × Rich-BM25`, `knn_k=13`, `prior_pow=0.45`) retrieves the closest vulnerability-fix examples from **`vulndb/` (10,385 clean records)**. Whenever RAG+LLM, NoRAG, and hybrid RAG kNN disagree on rank-1, `kod-analiz-ft` is invoked as a **Comparative MITRE CWE Arbiter** with official `1000.csv` definitions, and all four signals are fused via weighted Condorcet RRF (`2.2 / 0.9 / 1.7 / 1.2`). The bounded read-only agent invokes `kod_oku`, `sembol_ara`, Python AST `cagrilari_incele`, and `rag_ornek_ara` to produce a line-grounded audit report.

1. Set `RAG_API_KEY` in your shell (`$env:RAG_API_KEY = "<your-key>"` / `export RAG_API_KEY='<your-key>'`) and launch `baslat.bat` / `bash baslat.sh` (or `python rag_servis.py`). By default, the server binds strictly to loopback (`RAG_HOST=127.0.0.1`) with an explicit local CORS allowlist (`RAG_ALLOWED_ORIGINS`); set `RAG_HOST=0.0.0.0` explicitly only when connecting from a Docker Open WebUI container.
2. In **Open WebUI -> Admin Panel -> Settings -> Connections -> OpenAI API -> `+`**, enter `http://127.0.0.1:8000/v1` (or `http://host.docker.internal:8000/v1` on Windows/macOS Docker, `http://172.17.0.1:8000/v1` on Linux Docker, with `RAG_HOST=0.0.0.0`) and the same `RAG_API_KEY`.
3. Select model **`kod-analiz-rag`** in chat.

### Option C: Direct Open WebUI Built-In Knowledge RAG (Single-Turn Comparison)
1. Run `ollama create kod-analiz -f Modelfile` (`FROM kod-analiz-ft`).
2. Under **Settings -> Documents**, set Embedding Engine = **Ollama**, model = **`qwen3-emb-06b`** (`Top K = 3`).
3. Under **Workspace -> Knowledge**, upload the 16 category `.md` files from **`openwebui_kb/`** and attach them to the `kod-analiz` model.

---

## 3. Quick CLI Demo & Instant Verification

```bash
# 12 live demo files covering all 11 languages (ornek_kodlar/ — 12/12 exact CWE)
python demo.py ornek_kodlar/guvenli_sorgu.py
python demo.py ornek_kodlar/guvenli_kopya.cpp
python demo.py ornek_kodlar/komut_calistirma.py
python demo.py ornek_kodlar/sql_injection.php
python demo.py ornek_kodlar/xss_dom.js
python demo.py ornek_kodlar/buffer_overflow.c
python demo.py ornek_kodlar/path_traversal.java
python demo.py ornek_kodlar/komut_enjekte.ts
python demo.py ornek_kodlar/sql_enjekte.go
python demo.py ornek_kodlar/marshal_yukle.rb
python demo.py ornek_kodlar/xxe_xml.cs
python demo.py ornek_kodlar/kabuk_enjekte.sh

# Unit tests (54/54), per-set leakage check, val80 diagnostics, and 120-case summary
python -m unittest -v test_agent.py
python sizinti_kontrol.py
python dogrulama/val_dogrula.py
python toplu_test.py rapor
python rapor.py test
python rapor.py test_base_qwen25
python rapor.py test_coder7b
```

---

## 4. Datasets, Experience-Replay QLoRA (`FT-v4`), and Leakage Audit

- **Active Hybrid RAG Store (`vulndb/`) vs. Core Split (`veri_cokdilli.json`):** The initial core `kb` partition in `veri_cokdilli.json` holds **`1,062` records** (`vulndb_v1`), while the expanded runtime hybrid RAG store **`vulndb/`** holds **`10,385` clean vulnerability-fix vectors** across 23 CWE classes and 10 languages (excluding noisy commit-mined `BigVul`/`DiverseVul`; `qwen3-emb-06b` + `Rich-BM25`; `chroma.sqlite3` `81.26 MB < 100 MB`).
- **Two-Stage Clean QLoRA (`kod-analiz-ft`, base `Qwen/Qwen2.5-7B-Instruct`):**
  - *Stage 1 (`FT-v1`):* `3,216` multilingual examples (`r=16`, `40.3M` trainable parameters; `val_loss: 1.1358 → 0.1217`).
  - *Stage 2 (`FT-v4`, Experience Replay + MITRE CWE Arbiter):* `1,946` balanced examples on top of `FT-v1` (`750` replayed `v1` benchmark + safe examples, `676` short/medium real CVE functions, and `520` Comparative MITRE CWE Arbiter examples using official `1000.csv` definitions; `6.94 GB` peak VRAM on RTX 4060; `val_loss: 0.9700 → 0.0854`).
- **Per-Set Leakage Verification (`python sizinti_kontrol.py` + local QLoRA training audit):**
  - `test` (`n=76`, primary frozen hard split): **0 CVE, 0 MD5, max Jaccard `0.545` (strictly below `0.55`)** — max Jaccard **`0.462`** vs. `vulndb/` (`10,385`), **`0.545`** vs. `FT-v1` (`3,216`), **`0.330`** vs. `FT-v4` (`1,946`), and **`0.545`** vs. core `kb` (`1,062`) (`0/76` above threshold).
  - `ornek_kodlar/` (`n=12`): max Jaccard **`0.370`** vs. `vulndb/`, **`0.389`** vs. `FT-v1`, **`0.239`** vs. `FT-v4` — **`0` MD5, `0/12` above `0.55`**.
  - `kor_test_32.json` (`n=32`): max Jaccard **`0.467`** vs. `vulndb/` and **`0.316`** vs. `FT-v4` (`0/32` above threshold); excluding 3 short canonical hand-written templates overlapping `FT-v1` (`VULN-16` `0.722`, `SAFE-11` `0.615`, `SAFE-13` `0.575`), accuracy on the remaining **29 strictly clean cases remains `100.0%` (`29/29`, `14/14` safe)**.
  - `dogrulama/val_v3_clean.jsonl` (`n=220`, intermediate diagnostic set): `0` CVE / `0` MD5 / `0` Jaccard ≥ 0.55 vs. `test` (`max 0.429`), but **`43/220` records (`Jaccard ≥ 0.55`)** overlap with `vulndb/` and **`37/80` records** in `val80` appear in earlier QLoRA training files. Accordingly, `val80` is reported for diagnostics only, not as a held-out benchmark.

---

## 5. Evaluation Results

### A. Frozen 23-CWE Hard Split (`n=76`) and Combined 120-Case Summary (`python toplu_test.py rapor`)

Primary comparative evaluation uses the **76-case frozen 23-CWE hard split** (*0 CVE, 0 MD5, max Jaccard `0.545 < 0.55`*; **75.0% Top-1 / 86.8% Top-3 / 88.2% Family-3**). The 11-language balanced hand-written set (`kor_test_32.json`, clean `29/29 = 100.0%`) and live demo files (`ornek_kodlar/`, `12/12 = 100.0%`) are reported separately alongside the 120-case combined summary:

| Test Group | `n` | Safe/Vuln Split | Top-1 | Top-3 | Family-1 | Family-3 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| 1. Frozen 23-CWE Hard Split (`test`, real CVE + 4 benchmarks) | 76 | **100.0%** (`76/76`) | 75.0% | **86.8%** | 78.9% | **88.2%** |
| 2. 11-Language Balanced Hand-Written Set (`kor_test_32.json`) | 32 | **100.0%** (`32/32`) | **100.0%** | **100.0%** | **100.0%** | **100.0%** |
| 3. 11-Language Demo Files (`ornek_kodlar/`, 12 files) | 12 | **100.0%** (`12/12`) | **100.0%** | **100.0%** | **100.0%** | **100.0%** |
| **COMBINED SUMMARY** | **120** | **100.0% (`120/120`)** | **84.2% (`101/120`)** | **91.7% (`110/120`)** | **86.7% (`104/120`)** | **92.5% (`111/120`)** |

- **Summary (`n=120`, freshly re-evaluated on the hardened codebase):** Safe/Vulnerable accuracy **`120 / 120 (100.0%)`**, Candidate/Finding Recall **`102 / 102 (100.0%)`**, False Positive Rate **`0 / 18 (0.0%; two-sided Wilson 95% CI: [0.0%, 17.6%])`**, Combined Top-1 **`101 / 120 (84.2%)`**, Combined Top-3 **`110 / 120 (91.7%)`**, Combined Family-3 **`111 / 120 (92.5%)`**.
- **Verdict Trust-Tier Breakdown (`n=120`):** Python AST-verified `bulgu` (`B*`): **`3`** (`2` `kor_test_32`, `1` `ornek_12`, `0` `test`); line-verified `aday_ajan`: **`60`** (`43` `test`, `10` `kor_test_32`, `7` `ornek_12`); one-shot fallback `aday_yedek`: **`39`** (`33` `test`, `4` `kor_test_32`, `2` `ornek_12`); `bulgu_yok`: **`18`**; `kanit_yetersiz`: **`0`**.
- **Measured Arbiter & Pipeline Timing (`n=120`):** The MITRE CWE Arbiter triggered on `49 / 120` (`40.8%`) cases with a mean duration of **`2.18 s`** (`min 1.73 s`, `max 2.44 s`) (`test`: `43/76`, mean `2.17 s`, full-pipeline mean `15.92 s/file`; `kor_test_32`: `8.24 s/file`; `ornek_12`: `11.47 s/file`).
- **Automated Unit & Security Tests (`test_agent.py`):** **`54 / 54` passed (`< 1 s`)** — covering fail-closed `_sonlandir`, restricted CORS / `127.0.0.1` loopback binding, strict `CWE-22` path containment (rejecting `CWE-287`/`863`), and structured `sonuc` outputs.
- **Diagnostic Variant Comparison (`python dogrulama/val_dogrula.py`, `val80`, `n=80`):** 4-signal RRF scores: `FT-v1` `55.0% / 72.5%`, **`FT-v4` `63.7% / 78.8%` (`80.0%` Family-3)**, `FT-v5` `61.3% / 80.0%` *(diagnostic only; see leakage note in Section 4)*.

### B. Frozen 23-CWE Hard Split (`test`, `n=76`) — Baseline (`qwen2.5:7b`) vs. Final System (`FT-v4` + `vulndb/` `10,385`)

| Method (`test`, `n=76`, 23 CWE) | Top-1 (23 CWE) | Top-3 (23 CWE) | Family-1 | Family-3 |
| :--- | :---: | :---: | :---: | :---: |
| 1. Most frequent 3 CWEs (Majority Baseline) | 5.3% | 15.8% | 5.3% | 15.8% |
| 2a. LLM Only — Base `qwen2.5:7b` (No RAG) | 31.6% | 35.5% | 38.2% | 42.1% |
| **2b. LLM Only — `kod-analiz-ft` (`FT-v4`, No RAG)** | **67.1% (+35.5)** | **72.4% (+36.9)** | **69.7%** | **75.0%** |
| 3a. RAG Only — v1 (`1,062`, `mxbai-embed-large`) | 51.3% | 65.8% | 60.5% | 75.0% |
| **3b. RAG Only — v4 (`10,385`, `qwen3-emb-06b` + `Rich-BM25`)** | 51.3% | **71.1% (+5.3)** | 56.6% | 73.7% |
| 4a. One-Shot RAG + LLM (Base `qwen2.5:7b` + v1) | 55.3% | 72.4% | 63.2% | 76.3% |
| **4b. One-Shot RAG + LLM (`FT-v4` + `vulndb_v4`)** | **73.7% (+18.4)** | **82.9% (+10.5)** | **77.6%** | **84.2%** |
| 5a. Agentic AI + RAG (Base: `qwen2.5:7b` + v1) | 55.3% | 72.4% | 60.5% | 76.3% |
| 5b. Agentic AI + RAG (Intermediate: `FT-v1` + v3 `6,794`) | 75.0% | 81.6% | 76.3% | 82.9% |
| **5c. Agentic AI + Hybrid RAG + Arbiter (Final: `FT-v4` + v4)** | **75.0% (+19.7)** | **86.8% (+14.4)** | **78.9% (+18.4)** | **88.2% (+11.9)** |
| *Extra Baseline:* RAG + LLM (`qwen2.5-coder:7b` + v1, code-specific) | 61.8% | 72.4% | 71.1% | 77.6% |

- **Scripting, Web & Application Languages (`n=68`):** **`77.9%` Top-1 · `88.2%` Top-3 · `79.4%` Family-1 · `88.2%` Family-3** (`0` missed cases; mean `15.30 s/file`, overall `n=76` mean `15.92 s/file`).
- **Source Breakdown (`n=76`):** Standard 4 benchmarks (`n=47`) **`83.0%` Top-1 / `87.2%` Top-3**; real-world production `CVEfixes` (`n=29`) **`62.1%` Top-1 (`+24.2`) / `86.2%` Top-3 (`+31.0`) / `89.7%` Family-3 (`+31.1`)**.
- **Transparency Notes:** All 76 detections on the frozen hard split are model candidates requiring review (`43` `aday_ajan` + `33` `aday_yedek`; AST `bulgu=0`). `CWE-200` appears in positions 2–3 on `37/76` cases, contributing `2/76` (`+2.6 pp`) to Top-3 (`84.2%` without it), with zero effect on primary Top-1 (`75.0%`).
- **Ablations:** `FT-v2` (noisy BigVul/DiverseVul: `64.5%` T1 / `77.6%` T3), `FT-v3` (Stage-2 without replay: `72.4%` / `80.3%`), and `FT-v5` (`ckpt-201`, `val80` Top-1 `61.3% < 63.7%`, frozen `test` `75.0%` / `82.9%`) were discarded in favor of **`FT-v4` + `vulndb/` `10,385` + MITRE Arbiter**.

---

## 6. Known Limitations

- **Variant selection & `val80` overlap (D1):** Model variants (`FT-v1`..`FT-v5`) were observed on the 76-case test split during development, and `dogrulama/val_v3_clean.jsonl` (`n=220`) / `val80` (`n=80`) are not leakage-free (`43/220` Jaccard ≥ 0.55 vs. `vulndb/`; `37/80` present in QLoRA training sets).
- **Agent–classifier conditioning (D4):** The one-shot pre-classification (`on_siniflandirma`) is passed into the agent context, so agent verdicts are not statistically independent of the first-stage predictor.
- **Secondary `CWE-200` over-labelling (D5):** `CWE-200` appears in `40/76` hard-split lists (`37` times in positions 2–3) and `21/26` hand-written/demo vulnerable lists, adding `+2.6 pp` to Top-3 while leaving Top-1 unchanged.
- **Small safe-code sample (D6):** Specificity is measured over `n=18` safe files (`0/18` false positives; one-sided 95% Clopper-Pearson upper bound `15.3%`, two-sided Wilson 95% CI `[0.0%, 17.6%]`).
- **Python-only AST verification & candidate tiers (D11):** Deterministic AST confirmation (`bulgu`, `B*`) is limited to Python (`subprocess(..., shell=True)` and `eval`); all `76/76` hard-split detections remain human-review candidate tiers (`43` `aday_ajan`, `33` `aday_yedek`).
- **Language skew & multi-tenant ACLs (D9, D10):** `vulndb/` stores public CVE/CWE records without per-user ACL filtering and is skewed toward C (`33.6%`), PHP (`23.1%`), and Python (`14.8%`) (core `kb` is `46.7%` Python).

---

## 7. Repository File Map

- `Team8_CENG367_CENG472_Project_Report.pdf`: Full 34-page technical project report (architecture, implementation, leakage audit, results, and defect register)
- `HOW_TO_IMPLEMENT.md`, `Team8_CENG367_CENG472_How_to_Implement.pdf` & `rag.zip`: Concise Ollama / Ubuntu WSL2 / Windows setup & RAG embedding guide and portable submission archive
- `LICENSE`: MIT License
- `ortak.py`: 23-class CWE taxonomy, loopback Ollama client (`kod-analiz-ft`, `qwen3-emb-06b`), 11-language detection, and comment/docstring stripper
- `veri_hazirla.py` & `sizinti_kontrol.py`: Dataset construction and per-set leakage checks across `test` (`76`), `kor_test_32` (`32`), `ornek_kodlar` (`12`), and `val_v3_clean` (`220`)
- `rag_motoru.py`: Hybrid `qwen3-emb-06b` (`np.dot`) + `Rich-BM25` search (`hybrid_w=0.30`, `knn_k=13`, `prior_pow=0.45`), MITRE CWE Arbiter prompt, and one-shot analysis
- `agent.py` & `agent_araclari.py`: Bounded read-only tool loop, fail-closed `_sonlandir`, Python AST `B1` verification, 4-signal Condorcet RRF (`2.2/0.9/1.7/1.2`) + MITRE CWE Arbiter, and structured `sonuc` output
- `arayuz_servis.py` & `templates/index.html`: Standalone local browser UI (`127.0.0.1:8500`, demo/file loader, line-evidence highlighting, summary table, patch re-scan, Markdown/JSON export, SQLite scan history)
- `rag_servis.py`, `openwebui_kb/`, `Modelfile`, `Modelfile.ft`, `Modelfile.qwen3emb`: Open WebUI OpenAI-compatible loopback/CORS-hardened Flask API, Knowledge files, and offline Ollama definitions
- `dogrulama/` (`val_v3_clean.jsonl`, `val80_*.json`, `val_dogrula.py`): Reproducible intermediate diagnostic artifacts
- `ornek_kodlar/` (`12` files), `kor_test_32.json` (`32` hand-written cases), `toplu_test.py`: 11-language `120`-case combined evaluation and live demo suite
- `demo.py` / `degerlendir.py` / `degerlendir_ajan.py` / `rapor.py` / `test_agent.py` (`54` unit tests): CLI demo, evaluation harnesses, and automated test suite

---

## 8. License

This project is licensed under the **[MIT License](LICENSE)**. Copyright © 2026 **Nisanur Çelebi**, **Umida Salyyeva**, **Zülal Güneş**.
