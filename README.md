# Çok Dilli Kod Güvenliği Analizi (Agentic AI + Hibrit RAG + QLoRA + MITRE CWE Hakemi)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

## Proje ve Grup Bilgileri

| Alan | Bilgi |
| :--- | :--- |
| **Üniversite & Dersler** | Gazi Üniversitesi — **CENG367 (Scripting Languages)** & **CENG472 (Secure Coding)** |
| **Öğretim Üyesi** | Dr. Öğr. Üyesi Uraz Yavanoğlu |
| **Grup No** | 8 |
| **Grup Üyeleri** | **Nisanur Çelebi** (`24118080069`, CENG367) · **Umida Salyyeva** (`23118080411`, CENG367) · **Zülal Güneş** (`23118080789`, CENG472) |
| **GitHub Deposu** | **[https://github.com/KtoxTheNisa/script_proje](https://github.com/KtoxTheNisa/script_proje)** |
| **Teslim Paketi** | [`rag.zip`](rag.zip) *(kodlar, 10.385 vektörlü taşınabilir `vulndb/`, `ornek_kodlar/`, `openwebui_kb/` ve tutorial)* |
| **Kurulum & RAG Embed Rehberi** | **[HOW_TO_IMPLEMENT.md](HOW_TO_IMPLEMENT.md)** *(Ollama & Ubuntu WSL adım adım RAG embedding + örnek çalıştırmalar)* |
| **Eğitilmiş Model Dosyaları (GGUF)** | **[HuggingFace (`peachyogurt/kod-analiz-ft-v4-gguf`)](https://huggingface.co/peachyogurt/kod-analiz-ft-v4-gguf)** · **[Google Drive Yedek Klasörü](https://drive.google.com/drive/folders/1R3ZeOWgMjpyU3OHlrDjVDCBnAz-Zfg7I)** *(GitHub 100 MB sınırı nedeniyle; indirdikten sonra %100 çevrimdışı `ollama create` ile kurulur)* |
| **Lisans** | **[MIT License](LICENSE)** |

---

Kaynak kodu yerel ve çevrimdışı ortamda inceleyen, açık adaylarını kaynak satırlarıyla raporlayan ve düzeltilmiş kod (`Fixed Code`) öneren Agentic AI + hibrit RAG tabanlı analiz sistemi. Bilgi tabanı **23 ana MITRE CWE sınıfını** kapsar.

Sistem; kod-özel (coder/codex) modeller kullanmadan, genel **`Qwen2.5-7B-Instruct`** tabanı üzerine **iki aşamalı deneyim-tekrarlı QLoRA (`FT-v4`)** ile ince ayarlanmış yerel **`kod-analiz-ft`** modeli, genel çok dilli **`qwen3-emb-06b`** (`Qwen3-Embedding-0.6B`, 32K bağlam) embedding modeli, **`vulndb/`** (**10.385** temiz çiftli vektör — ChromaDB + `vektorler.npz`), kod-farkındalıklı **`np.dot` + `Rich-BM25` hibrit araması** (`hybrid_w=0.30`, `knn_k=13`, ters sınıf-frekansı `prior_pow=0.45`) ve çelişki durumlarında aynı modelle çalışan **Eğitilmiş Karşılaştırmalı MITRE CWE Hakemi** ile çalışır. Çalışma anında PyTorch veya bulut API gerektirmez.

Desteklenen 11 programlama dili: **Python, PHP, JavaScript, TypeScript, Ruby, Java, Go, C#, Shell, C, C++**. AST çağrı incelemesi Python ile sınırlıdır.

---

## 1. Çevrimdışı teslim hazırlığı

Varsayılan üretim modelleri **`kod-analiz-ft`** (`Qwen2.5-7B-Instruct` QLoRA `FT-v4` `Q4_K_M`, `4.36 GB`) ve **`qwen3-emb-06b`** (`Qwen3-Embedding-0.6B-Q8_0`, `610 MB`), bilgi tabanı ise depodaki hazır **`vulndb/`** (`10.385` temiz vektör) klasörüdür.

GitHub'ın 100 MB dosya sınırı nedeniyle iki `.gguf` modeli tek seferlik indirme için hem **HuggingFace** hem **Google Drive** üzerinde sunulmuştur:
- **HuggingFace:** https://huggingface.co/peachyogurt/kod-analiz-ft-v4-gguf
  - [`kod-analiz-ft-v4_Q4_K_M.gguf`](https://huggingface.co/peachyogurt/kod-analiz-ft-v4-gguf/resolve/main/kod-analiz-ft-v4_Q4_K_M.gguf) (`4.36 GB`)
  - [`Qwen3-Embedding-0.6B-Q8_0.gguf`](https://huggingface.co/peachyogurt/kod-analiz-ft-v4-gguf/resolve/main/Qwen3-Embedding-0.6B-Q8_0.gguf) (`610 MB`)
- **Google Drive Yedek:** https://drive.google.com/drive/folders/1R3ZeOWgMjpyU3OHlrDjVDCBnAz-Zfg7I

```bash
# 0) İki GGUF dosyasını proje klasörüne bir kez indirin (veya Google Drive / USB'den kopyalayın):
curl -L -o kod-analiz-ft-v4_Q4_K_M.gguf https://huggingface.co/peachyogurt/kod-analiz-ft-v4-gguf/resolve/main/kod-analiz-ft-v4_Q4_K_M.gguf
curl -L -o Qwen3-Embedding-0.6B-Q8_0.gguf https://huggingface.co/peachyogurt/kod-analiz-ft-v4-gguf/resolve/main/Qwen3-Embedding-0.6B-Q8_0.gguf

# Bu noktadan sonra interneti tamamen kapatabilirsiniz (%100 offline):
# 1) Fine-tuned LLM (Qwen2.5-7B-Instruct QLoRA FT-v4 Q4_K_M)
ollama create kod-analiz-ft -f Modelfile.ft

# 2) Çok dilli embedding (Qwen3-Embedding-0.6B-Q8_0.gguf)
ollama create qwen3-emb-06b -f Modelfile.qwen3emb
```

*(İsteğe bağlı olarak stok taban modellerle çalıştırmak için `LLM_MODEL=qwen2.5:7b` ve `EMB_MODEL=mxbai-embed-large` ortam değişkenleri kullanılabilir; ancak depodaki `vulndb/` indeksi 1024-boyutlu `qwen3-emb-06b` vektörleriyle hazırlanmıştır.)*

Teslimde `ollama list` ile `kod-analiz-ft` ve `qwen3-emb-06b` modellerinin yerelde bulunduğunu doğrulayın. Python paketlerini çevrimdışı kurmak için `python -m pip install --no-index --find-links <paket_dizini> -r requirements.txt` kullanın. Varsayılan Ollama adresi `127.0.0.1:11434` olup yalnızca loopback adresleri kabul edilir; bulut desteği olan Ollama sürümlerinde `OLLAMA_NO_CLOUD=1` kullanın. Yalnızca CPU üzerinde çalıştırmak için `OLLAMA_NUM_GPU=0` ayarlanabilir.

---

## 2. Web Arayüzü ve Open WebUI + Ollama Seçenekleri

### Seçenek A (Önerilen): Bağımsız Yerel Web Arayüzü (`arayuz_servis.py`)
Docker veya harici bir arayüze gerek kalmadan doğrudan tarayıcıda çalışan yerleşik Flask + HTML/CSS/JS arayüzüdür (12 hazır örnek kod seçici, dosya yükleme, `Analiz Özeti` tablosu, kanıt satırı işaretlemesi, `Fixed Code` tek tıkla yeniden doğrulama, getirilen `vulndb/` yama inceleyici, Markdown/JSON dışa aktarma ve yerel SQLite tarama geçmişi):

```bash
python arayuz_servis.py
# Tarayıcıdan açın: http://127.0.0.1:8500
```

### Seçenek B: OpenAI-Uyumlu Flask Servisi ile Open WebUI Bağlantısı (`rag_servis.py`)

Her kod analizinde `qwen3-emb-06b` + saf Python/NumPy **kod-farkındalıklı `Rich-BM25`** (camelCase/snake_case alt-belirteçleri + API çağrı bigramları) hibrit skorlaması (`0.70 × np.dot + 0.30 × Rich-BM25`, `knn_k=13`, `prior_pow=0.45`) kullanılarak **`vulndb/` içindeki 10.385 temiz kayıttan** en yakın örnekler ilk model turuna verilir. RAG+LLM, NoRAG ve hibrit RAG kNN sinyalleri ilk sırada çelişirse aynı `kod-analiz-ft` modeli resmi MITRE `1000.csv` tanımlarıyla **Karşılaştırmalı CWE Hakemi** olarak devreye girer ve 4 sinyal Condorcet ağırlıklı RRF (`2.2 / 0.9 / 1.7 / 1.2`) ile birleştirilir. Ajan; `kod_oku`, `sembol_ara`, Python AST `cagrilari_incele` ve `rag_ornek_ara` araçlarını seçerek satır kanıtlı rapor üretir.

1. Oturumda `RAG_API_KEY` belirleyin (`$env:RAG_API_KEY = "<anahtarınız>"` / `export RAG_API_KEY='<anahtarınız>'`) ve `baslat.bat` / `bash baslat.sh` (veya `python rag_servis.py`) çalıştırın. Servis varsayılan olarak yalnızca yerel geri-döngü adresini (`RAG_HOST=127.0.0.1`) ve açık yerel CORS beyaz listesini (`RAG_ALLOWED_ORIGINS`) kabul eder; Docker içindeki Open WebUI bağlantısı için `RAG_HOST=0.0.0.0` açıkça ayarlanmalıdır.
2. **Open WebUI -> Admin Panel -> Settings -> Connections -> OpenAI API -> `+`** ekranına yerel host için `http://127.0.0.1:8000/v1` (Docker için `RAG_HOST=0.0.0.0` ile `http://host.docker.internal:8000/v1` veya Linux'ta `http://172.17.0.1:8000/v1`) ve aynı `RAG_API_KEY` değerini girin.
3. Sohbet ekranından **`kod-analiz-rag`** modelini seçin.

### Seçenek C: Doğrudan Open WebUI Knowledge ile tek çağrılı RAG karşılaştırması
1. `ollama create kod-analiz -f Modelfile` (`FROM kod-analiz-ft`) komutunu çalıştırın.
2. **Settings -> Documents** altında Embedding Engine = **Ollama**, model = **`qwen3-emb-06b`** (`Top K = 3`) seçin.
3. **Workspace -> Knowledge** altında **`openwebui_kb/`** klasöründeki 16 adet kategori `.md` dosyasını yükleyip `kod-analiz` modeline bağlayın.

---

## 3. Terminalden Hızlı Deneme ve Tek Komutta 120 Örneklik Doğrulama

```bash
# 11 dilin tamamını kapsayan 12 canlı demo dosyası (ornek_kodlar/ — 12/12 Tam CWE)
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

# Birim testleri (54/54), set-bazlı veri sızıntısı denetimi, val80 karşılaştırması ve 120 örneklik rapor
python -m unittest -v test_agent.py
python sizinti_kontrol.py
python dogrulama/val_dogrula.py
python toplu_test.py rapor
python rapor.py test
python rapor.py test_base_qwen25
python rapor.py test_coder7b
```

---

## 4. Veri Seti, Deneyim-Tekrarlı QLoRA (`FT-v4`) ve Veri Sızıntısı Denetimi

- **Aktif Hibrit RAG Bilgi Tabanı (`vulndb/`) vs Çekirdek Bölme (`veri_cokdilli.json`):** `veri_cokdilli.json` içindeki başlangıç çekirdek `kb` bölmesi **`1.062` kayıt** (`vulndb_v1`) içerir; sistemin çalışma anında aktif olarak yüklediği genişletilmiş hibrit RAG vektör deposu **`vulndb/`** ise **`10.385` temiz çiftli (zafiyet + yama) vektör** barındırır (23 CWE sınıfı, 10 dil; gürültülü commit-bazlı `BigVul`/`DiverseVul` hariç; `qwen3-emb-06b` + `Rich-BM25`; `chroma.sqlite3` `81.26 MB < 100 MB`).
- **İki Aşamalı Temiz QLoRA (`kod-analiz-ft`, genel `Qwen/Qwen2.5-7B-Instruct`):**
  - *Aşama 1 (`FT-v1`):* `3.216` çok dilli örnek (`r=16`, `40.3M` parametre; `val_loss: 1.1358 → 0.1217`).
  - *Aşama 2 (`FT-v4`, Deneyim-Tekrarlı + MITRE CWE Hakemi):* `FT-v1` üzerinden `1.946` dengeli örnekle (`750` `v1` benchmark + güvenli tekrar + `676` kısa/orta gerçek CVE fonksiyonu + `520` resmi `1000.csv` tanımlı Karşılaştırmalı MITRE CWE Hakemi; `6.94 GB` VRAM, sıfır RAM taşması; `val_hdr: 0.9700 → 0.0854`).
- **Set-Bazlı Veri Sızıntısı Doğrulaması (`python sizinti_kontrol.py` + yerel QLoRA eğitim denetimi):**
  - `test` (`n=76`, donmuş ana test kümesi): **0 CVE, 0 MD5, maks. Jaccard `0.545` (eşik `0.55` altında)** — `vulndb/` (`10.385`) ile maks. Jaccard **`0.462`**, `FT-v1` (`3.216`) ile **`0.545`**, `FT-v4` (`1.946`) ile **`0.330`**, çekirdek `kb` (`1.062`) ile **`0.545`** (`0/76` eşik üstü).
  - `ornek_kodlar/` (`n=12`): `vulndb/` ile maks. Jaccard **`0.370`**, `FT-v1` ile **`0.389`**, `FT-v4` ile **`0.239`** — **`0` MD5, `0/12` eşik üstü (`< 0.55`)**.
  - `kor_test_32.json` (`n=32`): aktif `vulndb/` ile maks. Jaccard **`0.467`** ve `FT-v4` ile **`0.316`** (`0/32` eşik üstü); `FT-v1` ile kısa şablon benzerliği gösteren 3 el-yazımı kalıp (`VULN-16` `0.722`, `SAFE-11` `0.615`, `SAFE-13` `0.575`) hariç tutulduğunda kalan **29 temiz örnekte de sonuç `%100.0` (`29/29`, `14/14` güvenli)** olarak korunmaktadır.
  - `dogrulama/val_v3_clean.jsonl` (`n=220`, ara doğrulama): `test` ile `0` CVE / `0` MD5 / `0` Jaccard ≥ 0.55 (`maks. 0.429`); buna karşılık aktif `vulndb/` ile **`43/220` kayıt (`Jaccard ≥ 0.55`)** ve `val80` (`n=80`) alt kümesinde önceki QLoRA eğitim aşamalarıyla **`37/80` kayıt** çakışmaktadır. Bu nedenle `val80` sızıntısız (held-out) bir doğrulama kümesi olarak kullanılmaz.

---

## 5. Değerlendirme Sonuçları

### A. Donmuş 23-CWE Ana Kıyaslaması (`n=76`) ve 120 Örneklik Birleşik Özet (`python toplu_test.py rapor`)

Birincil karşılaştırmalı değerlendirme **76 örneklik donmuş 23-CWE testi** (*0 CVE, 0 MD5, maks. Jaccard `0.545 < 0.55`*; **%75.0 Top-1 / %86.8 Top-3 / %88.2 Aile-3**) üzerinden yapılır; 11 dilli dengeli kör test (`kor_test_32.json`, temiz `29/29 = %100.0`) ve canlı demo dosyaları (`ornek_kodlar/`, `12/12 = %100.0`) ile birlikte 120 örneklik birleşik özet aşağıda verilmiştir:

| Test Grubu | `n` | Güvenli/Zafiyet Ayrımı | Top-1 | Top-3 | Aile-1 | Aile-3 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| 1. Donmuş 23-CWE Testi (`test`, gerçek CVE + 4 benchmark) | 76 | **%100.0** (`76/76`) | %75.0 | **%86.8** | %78.9 | **%88.2** |
| 2. 11-Dilli Güvenli/Zafiyetli Kör Test (`kor_test_32.json`) | 32 | **%100.0** (`32/32`) | **%100.0** | **%100.0** | **%100.0** | **%100.0** |
| 3. 11-Dilli Demo Dosyaları (`ornek_kodlar/`, 12 dosya) | 12 | **%100.0** (`12/12`) | **%100.0** | **%100.0** | **%100.0** | **%100.0** |
| **TOPLAM BİRLEŞİK MASTER TEST** | **120** | **%100.0 (`120/120`)** | **%84.2 (`101/120`)** | **%91.7 (`110/120`)** | **%86.7 (`104/120`)** | **%92.5 (`111/120`)** |

- **Özet (`n=120`, güncel sertleştirilmiş kod üzerinde yeniden koşuldu):** Güvenli/Zafiyet Ayrımı **`120 / 120 (%100.0)`**, Aday/Bulgu Recall **`102 / 102 (%100.0)`**, Yanlış Alarm Oranı (FPR) **`0 / 18 (%0.0; Wilson %95 GA: [%0.0, %17.6])`**, Birleşik Top-1 **`101 / 120 (%84.2)`**, Birleşik Top-3 **`110 / 120 (%91.7)`**, Birleşik Top-3 Aile **`111 / 120 (%92.5)`**.
- **Güven Kademesi Dağılımı (`n=120`):** Python AST doğrulamalı `bulgu` (`B*`): **`3`** (`2` `kor_test_32`, `1` `ornek_12`, `0` `test`), satır alıntılı `aday_ajan`: **`60`** (`43` `test`, `10` `kor_test_32`, `7` `ornek_12`), tek-turlu yedek `aday_yedek`: **`39`** (`33` `test`, `4` `kor_test_32`, `2` `ornek_12`), `bulgu_yok`: **`18`**, `kanit_yetersiz`: **`0`**.
- **Ölçülen Hakem ve Hat Süreleri (`n=120`):** MITRE CWE Hakemi `49 / 120` (`%40.8`) örnekte devreye girmiş ve ortalama **`2.18 sn`** (`min 1.73 sn`, `max 2.44 sn`) sürmüştür (`test`: `43/76`, ort. `2.17 sn`, toplam ajan hattı ort. `15.92 sn/kod`; `kor_test_32`: `8.24 sn/kod`; `ornek_12`: `11.47 sn/kod`).
- **Otomatik Yazılım ve Güvenlik Birim Testleri (`test_agent.py`):** **`54 / 54` geçti (`< 1 sn`)** — fail-closed `_sonlandir`, dar CORS / `127.0.0.1` dinleme, `CWE-22` sınır kontrolü (`CWE-287`/`863` reddi) ve yapılandırılmış `sonuc` doğrulaması dâhil.
- **Ara Sürüm Karşılaştırması (`python dogrulama/val_dogrula.py`, `val80`, `n=80`):** 4-sinyalli RRF'de `FT-v1` `%55.0 / %72.5`, **`FT-v4` `%63.7 / %78.8` (`%80.0` Aile-3)**, `FT-v5` `%61.3 / %80.0` *(not: `val_v3_clean` ile `vulndb/` arasında `43/220` Jaccard ≥ 0.55 ve `val80` içinde `37/80` eğitim çakışması bulunduğundan `val80` yalnızca geliştirme içi ara kontrol kaydıdır; ana değerlendirme donmuş `test` kümesidir)*.

### B. Donmuş 23-CWE Testi (`test`, `n=76`; 0 CVE, 0 MD5, maks. Jaccard 0.545 < 0.55) — Taban (`qwen2.5:7b`) vs Teslim (`FT-v4` + `vulndb/` `10.385`)

| Yöntem (`test`, `n=76`, 23 CWE) | Top-1 (23 CWE) | Top-3 (23 CWE) | Top-1 Aile | Top-3 Aile |
| :--- | :---: | :---: | :---: | :---: |
| 1. En sık 3 CWE (Taban) | %5.3 | %15.8 | %5.3 | %15.8 |
| 2a. Sadece LLM — Taban `qwen2.5:7b` (RAG yok) | %31.6 | %35.5 | %38.2 | %42.1 |
| **2b. Sadece LLM — `kod-analiz-ft` (`FT-v4`, RAG yok)** | **%67.1 (+35.5)** | **%72.4 (+36.9)** | **%69.7** | **%75.0** |
| 3a. Sadece RAG — v1 (`1.062`, `mxbai-embed-large`) | %51.3 | %65.8 | %60.5 | %75.0 |
| **3b. Sadece RAG — v4 (`10.385`, `qwen3-emb-06b` + `Rich-BM25`)** | %51.3 | **%71.1 (+5.3)** | %56.6 | %73.7 |
| 4a. Tek-Turlu RAG + LLM (Taban `qwen2.5:7b` + v1) | %55.3 | %72.4 | %63.2 | %76.3 |
| **4b. Tek-Turlu RAG + LLM (`FT-v4` + `vulndb_v4`)** | **%73.7 (+18.4)** | **%82.9 (+10.5)** | **%77.6** | **%84.2** |
| 5a. Agentic AI + RAG (Taban: `qwen2.5:7b` + v1) | %55.3 | %72.4 | %60.5 | %76.3 |
| 5b. Agentic AI + RAG (Ara Sürüm: `FT-v1` + v3 `6.794`) | %75.0 | %81.6 | %76.3 | %82.9 |
| **5c. Agentic AI + Hibrit RAG + Hakem (Teslim: `FT-v4` + v4)** | **%75.0 (+19.7)** | **%86.8 (+14.4)** | **%78.9 (+18.4)** | **%88.2 (+11.9)** |
| *Ek Karşılaştırma:* RAG + LLM (`qwen2.5-coder:7b` + v1, kod-özel) | %61.8 | %72.4 | %71.1 | %77.6 |

- **Betik, Web & Uygulama Dilleri (`n=68`):** **`%77.9` Top-1 · `%88.2` Top-3 · `%79.4` Top-1 Aile · `%88.2` Top-3 Aile** (`0` kaçırılan aday; toplam ajan hattı ort. `15.30 sn/kod`, tüm `n=76` ort. `15.92 sn/kod`).
- **Kaynak Bazlı Kırılım (`n=76`):** Standart 4 benchmark (`n=47`) **`%83.0` Top-1 / `%87.2` Top-3**; gerçek üretim `CVEfixes` (`n=29`) **`%62.1` Top-1 (`+24.2`) / `%86.2` Top-3 (`+31.0`) / `%89.7` Top-3 Aile (`+31.1`)**.
- **Şeffaflık Notları:** Donmuş `test` (`n=76`) kümesindeki tüm 76 tespit model adayıdır (`43` `aday_ajan` + `33` `aday_yedek`; AST `bulgu=0`). `CWE-200` 2–3. sıralarda `37/76` kez önerilmiş olup Top-3'e katkısı `2/76` (`+2.6` puan; hariç Top-3 `%84.2`); birincil metrik olan Top-1 (`%75.0`) bundan etkilenmez.
- **Ablasyonlar:** `FT-v2` (gürültülü BigVul/DiverseVul + çeldirici: `%64.5` T1 / `%77.6` T3), `FT-v3` (tekrarsız Aşama-2: `%72.4` / `%80.3`) ve `FT-v5` (`ckpt-201`, `val80` Top-1 `%61.3 < %63.7`, donmuş `test` `%75.0` / `%82.9`) elenmiş; **`FT-v4` + `vulndb/` `10.385` + MITRE Hakem** teslim sürümü olarak seçilmiştir.

---

## 6. Bilinen Sınırlamalar

- **Model seçimi ve `val80` çakışması (D1):** Geliştirme sırasında model sürümleri (`FT-v1`..`FT-v5`) 76 örneklik `test` kümesinde de gözlemlenmiştir; ayrıca `dogrulama/val_v3_clean.jsonl` (`n=220`) aktif `vulndb/` ile `43/220` kayıt (`Jaccard ≥ 0.55`) ve `val80` (`n=80`) önceki QLoRA eğitim verileriyle `37/80` kayıt paylaştığından bağımsız bir held-out seçim kümesi değildir.
- **Ajan-sınıflandırıcı bağımlılığı (D4):** Tek-turlu ön sınıflandırma çıktısı (`on_siniflandirma`) ajan döngüsüne bağlam olarak verilir; ajan kararları birinci aşamadan istatistiksel olarak bağımsız değildir.
- **`CWE-200` aşırı etiketlemesi (D5):** `CWE-200`, donmuş `test` (`n=76`) kümesinde `40/76` tahmin listesinde (`37` kez 2–3. sırada) ve el-yazımı/demo zafiyetli örneklerin `21/26`'sında yer alarak Top-3 doğruluğunu `+2.6` puan yükseltir (Top-1 metriği etkilenmez).
- **Küçük güvenli örnek kümesi (D6):** Güvenli kod özgüllüğü `n=18` örnekle ölçülmüştür (`0/18` yanlış alarm; %95 tek taraflı Clopper-Pearson üst sınırı `%15.3`, iki taraflı Wilson %95 güven aralığı `[%0.0, %17.6]`).
- **Yalnızca Python için AST doğrulaması ve aday kademeleri (D11):** Deterministik AST bulgu doğrulaması (`bulgu`, `B*`) yalnızca Python (`subprocess(..., shell=True)` ve `eval`) için mevcuttur; donmuş `test` (`n=76`) kümesindeki tüm tespitler insan incelemesi gerektiren aday kademesindedir (`43` `aday_ajan`, `33` `aday_yedek`, `0` AST `bulgu`).
- **Dil dengesizliği ve çok-kiracılı erişim (D9, D10):** `vulndb/` kamusal CVE/CWE kayıtlarını içerir, kullanıcı/kiracı bazlı erişim filtresi (ACL) barındırmaz ve dil dağılımı dengesizdir (aktif `vulndb/` C `%33.6`, PHP `%23.1`, Python `%14.8` ağırlıklı; çekirdek `kb` `%46.7` Python).

---

## 7. Dosya Özeti

- `HOW_TO_IMPLEMENT.md` & `rag.zip` : Ollama / Ubuntu WSL adım adım RAG embedding, kurulum, örnek çalıştırma rehberi ve taşınabilir teslim paketi
- `LICENSE` : MIT Lisansı
- `ortak.py` : 23-sınıf CWE eşlemesi, yerel model seçimi (`kod-analiz-ft`, `qwen3-emb-06b`), 11-dil tespiti ve yorum temizleyici
- `veri_hazirla.py` & `sizinti_kontrol.py` : Veri hazırlama ve `test` (`76`), `kor_test_32` (`32`), `ornek_kodlar` (`12`) + `val_v3_clean` (`220`) için set-bazlı sızıntı doğrulaması
- `rag_motoru.py` : `qwen3-emb-06b` (`np.dot`) + `Rich-BM25` hibrit araması (`hybrid_w=0.30`, `knn_k=13`, `prior_pow=0.45`), MITRE CWE Hakemi promptu ve LLM kod analizi
- `agent.py` & `agent_araclari.py` : Salt okunur araç döngüsü, fail-closed `_sonlandir`, Python AST `B1` doğrulaması, 4-sinyalli Condorcet RRF (`2.2/0.9/1.7/1.2`) + MITRE CWE Hakemi ve yapılandırılmış `sonuc` çıktısı
- `arayuz_servis.py` & `templates/index.html` : Bağımsız yerel web arayüzü (`127.0.0.1:8500`, örnek/dosya yükleyici, satır kanıtı vurgulama, `Analiz Özeti`, yama yeniden tarama, Markdown/JSON indirme ve SQLite geçmişi)
- `rag_servis.py`, `openwebui_kb/`, `Modelfile`, `Modelfile.ft`, `Modelfile.qwen3emb` : Open WebUI (OpenAI-uyumlu loopback/CORS kısıtlı Flask API & Knowledge) ve çevrimdışı Ollama teslim dosyaları
- `dogrulama/` (`val_v3_clean.jsonl`, `val80_*.json`, `val_dogrula.py`) : Tekrarlanabilir ara doğrulama ve sürüm seçimi kanıtları
- `ornek_kodlar/` (`12` dosya), `kor_test_32.json` (`32` kör örnek), `toplu_test.py` : 11 dilli `120` örneklik birleşik değerlendirme ve canlı demo paketi
- `demo.py` / `degerlendir.py` / `degerlendir_ajan.py` / `rapor.py` / `test_agent.py` (`54` birim testi) : CLI deneme, kıyaslama ve doğrulama betikleri

---

## 8. Lisans

Bu proje **[MIT Lisansı](LICENSE)** ile lisanslanmıştır. Telif Hakkı © 2026 **Nisanur Çelebi**, **Umida Salyyeva**, **Zülal Güneş**.
