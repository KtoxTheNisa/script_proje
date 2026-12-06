# Çok Dilli Kod Güvenliği Analizi (Agentic AI + Hibrit RAG + QLoRA + MITRE CWE Hakemi)

Kaynak kodu yerel ve çevrimdışı ortamda inceleyen, açık adaylarını kaynak satırlarıyla raporlayan ve düzeltilmiş kod (`Fixed Code`) öneren Agentic AI + hibrit RAG tabanlı analiz sistemi. Bilgi tabanı **23 ana MITRE CWE sınıfını** kapsar.

Sistem; kod-özel (coder/codex) modeller kullanmadan, genel **`Qwen2.5-7B-Instruct`** tabanı üzerine **%0.0 veri sızıntılı iki aşamalı deneyim-tekrarlı QLoRA (`FT-v4`)** ile ince ayarlanmış yerel **`kod-analiz-ft`** modeli, genel çok dilli **`qwen3-emb-06b`** (`Qwen3-Embedding-0.6B`, 32K bağlam) embedding modeli, **`vulndb/`** (**10.385** temiz çiftli vektör — ChromaDB + `vektorler.npz`), kod-farkındalıklı **`np.dot` + `Rich-BM25` hibrit araması** (`hybrid_w=0.30`, `knn_k=13`, ters sınıf-frekansı `prior_pow=0.45`) ve çelişki durumlarında aynı modelle çalışan **Eğitilmiş Karşılaştırmalı MITRE CWE Hakemi** ile çalışır. Çalışma anında PyTorch veya bulut API gerektirmez.

Desteklenen 11 programlama dili: **Python, PHP, JavaScript, TypeScript, Ruby, Java, Go, C#, Shell, C, C++**. AST çağrı incelemesi Python ile sınırlıdır.

---

## 1. Çevrimdışı teslim hazırlığı

Varsayılan üretim modelleri **`kod-analiz-ft`** (`Qwen2.5-7B-Instruct` QLoRA `FT-v4` `Q4_K_M`, `4.68 GB`) ve **`qwen3-emb-06b`** (`Qwen3-Embedding-0.6B-Q8_0`, `639 MB`), bilgi tabanı ise depodaki hazır **`vulndb/`** (`10.385` temiz vektör) klasörüdür.

```bash
# 1) Fine-tuned LLM (Qwen2.5-7B-Instruct QLoRA FT-v4 Q4_K_M — kod-analiz-ft-v4_Q4_K_M.gguf, 4.68 GB)
ollama create kod-analiz-ft -f Modelfile.ft

# 2) Çok dilli embedding (Qwen3-Embedding-0.6B-Q8_0.gguf, 639 MB)
ollama create qwen3-emb-06b -f Modelfile.qwen3emb
```

*(İsteğe bağlı olarak stok taban modellerle çalıştırmak için `LLM_MODEL=qwen2.5:7b` ve `EMB_MODEL=mxbai-embed-large` ortam değişkenleri kullanılabilir; ancak depodaki `vulndb/` indeksi 1024-boyutlu `qwen3-emb-06b` vektörleriyle hazırlanmıştır.)*

Teslimde `ollama list` ile `kod-analiz-ft` ve `qwen3-emb-06b` modellerinin yerelde bulunduğunu doğrulayın. Python paketlerini çevrimdışı kurmak için `python -m pip install --no-index --find-links <paket_dizini> -r requirements.txt` kullanın. Varsayılan Ollama adresi `127.0.0.1:11434` olup yalnızca loopback adresleri kabul edilir; bulut desteği olan Ollama sürümlerinde `OLLAMA_NO_CLOUD=1` kullanın. Yalnızca CPU üzerinde çalıştırmak için `OLLAMA_NUM_GPU=0` ayarlanabilir.

---

## 2. Open WebUI + Ollama Bağlantısı (İki Teslim Seçeneği)

### Seçenek A: Flask üzerinden yerel ajan, hibrit RAG ve MITRE CWE Hakemi (Teslim yolu)

Her kod analizinde `qwen3-emb-06b` + saf Python/NumPy **kod-farkındalıklı `Rich-BM25`** (camelCase/snake_case alt-belirteçleri + API çağrı bigramları) hibrit skorlaması (`0.70 × np.dot + 0.30 × Rich-BM25`, `knn_k=13`, `prior_pow=0.45`) kullanılarak **`vulndb/` içindeki 10.385 temiz kayıttan** en yakın örnekler ilk model turuna verilir. RAG+LLM, NoRAG ve hibrit RAG kNN sinyalleri ilk sırada çelişirse aynı `kod-analiz-ft` modeli resmi MITRE `1000.csv` tanımlarıyla **Karşılaştırmalı CWE Hakemi** olarak devreye girer ve 4 sinyal Condorcet ağırlıklı RRF (`2.2 / 0.9 / 1.7 / 1.2`) ile birleştirilir. Ajan; `kod_oku`, `sembol_ara`, Python AST `cagrilari_incele` ve `rag_ornek_ara` araçlarını seçerek satır kanıtlı rapor üretir.

1. Oturumda `RAG_API_KEY` belirleyin (`$env:RAG_API_KEY = "<anahtarınız>"` / `export RAG_API_KEY='<anahtarınız>'`) ve `baslat.bat` / `bash baslat.sh` (veya `python rag_servis.py`) çalıştırın.
2. **Open WebUI -> Admin Panel -> Settings -> Connections -> OpenAI API -> `+`** ekranına `http://host.docker.internal:8000/v1` (Linux Docker `http://172.17.0.1:8000/v1`, yerel host `http://localhost:8000/v1`) ve aynı `RAG_API_KEY` değerini girin.
3. Sohbet ekranından **`kod-analiz-rag`** modelini seçin.

### Seçenek B: Doğrudan Open WebUI Knowledge ile tek çağrılı RAG karşılaştırması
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

# Birim testleri (50/50), sıfır veri sızıntısı (%0.0) ve 120 örneklik birleşik ana rapor
python -m unittest -v test_agent.py
python sizinti_kontrol.py
python toplu_test.py rapor
python rapor.py test
python rapor.py test_base_qwen25
python rapor.py test_coder7b
```

---

## 4. Veri Seti, Deneyim-Tekrarlı QLoRA (`FT-v4`) ve Sıfır Veri Sızıntısı (`%0.0`)

- **Aktif Hibrit RAG Bilgi Tabanı (`vulndb/`):** **`10.385` temiz çiftli (zafiyet + yama) örnek** (23 CWE sınıfı, 10 dil; gürültülü commit-bazlı `BigVul`/`DiverseVul` hariç; `qwen3-emb-06b` + `Rich-BM25`; en büyük dosya `chroma.sqlite3` `81.26 MB < 100 MB`).
- **İki Aşamalı Temiz QLoRA (`kod-analiz-ft`, genel `Qwen/Qwen2.5-7B-Instruct`):**
  - *Aşama 1 (`FT-v1`):* `3.216` temiz çok dilli örnek (`r=16`, `40.3M` parametre; `val_loss: 1.1358 → 0.1217`).
  - *Aşama 2 (`FT-v4`, Deneyim-Tekrarlı + MITRE CWE Hakemi):* `FT-v1` üzerinden `1.946` dengeli örnekle (`750` `v1` benchmark + güvenli tekrar + `676` kısa/orta gerçek CVE fonksiyonu + `520` resmi `1000.csv` tanımlı Karşılaştırmalı MITRE CWE Hakemi; `6.94 GB` VRAM, sıfır RAM taşması; `val_hdr: 0.9700 → 0.0854`).
- **Sıfır Veri Sızıntısı (`python sizinti_kontrol.py`):**
  - `[1–3]` Çekirdek kümeler (`kb=1.062`, `train=287`, `test=76`): `0` kod/meta sızıntısı, `0` ortak CVE/MD5, `Maks Jaccard <= 0.545 < 0.55`.
  - `[4]` Aktif `vulndb/` (`10.385` vektör) `<->` `test` (`76`): Ortak CVE **`0`**, Ortak MD5 **`0`**, `Jaccard >= 0.55`: **`0`**.
  - `[5]` Aktif `vulndb/` (`10.385` vektör) `<->` `kor_test_32` + `ornek_kodlar` (`44` örnek): Ortak MD5 **`0`**, `Jaccard >= 0.55`: **`0`** → **`SONUÇ: VERİ SIZINTISI %0.0`**.

---

## 5. Değerlendirme Sonuçları (`%0.0` Veri Sızıntısı)

### A. 120 Örneklik Birleşik Ana Test Raporu (`python toplu_test.py rapor` — 11 Dil, 23 CWE + Güvenli)

Tüm test gruplarını tek tabloda birleştiren 120 sızıntısız örneklik ana ölçüm (`kod-analiz-ft` `FT-v4` + `vulndb/` `10.385` + MITRE Hakem):

| Test Grubu (`%0.0` Sızıntı) | `n` | Güvenli/Zafiyet Ayrımı | Top-1 | Top-3 | Aile-1 | Aile-3 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| 1. Donmuş 23-CWE Testi (`test`, gerçek CVE + 4 benchmark) | 76 | **%100.0** (`76/76`) | %75.0 | **%88.2** | %78.9 | **%89.5** |
| 2. 11-Dilli Güvenli/Zafiyetli Kör Test (`kor_test_32.json`) | 32 | **%100.0** (`32/32`) | **%100.0** | **%100.0** | **%100.0** | **%100.0** |
| 3. 11-Dilli Demo Dosyaları (`ornek_kodlar/`, 12 dosya) | 12 | **%100.0** (`12/12`) | **%100.0** | **%100.0** | **%100.0** | **%100.0** |
| **TOPLAM BİRLEŞİK MASTER TEST** | **120** | **%100.0 (`120/120`)** | **%84.2 (`101/120`)** | **%92.5 (`111/120`)** | **%86.7 (`104/120`)** | **%93.3 (`112/120`)** |

- **Özet (`n=120`):** Güvenli/Zafiyet Ayrımı **`120 / 120 (%100.0)`**, Zafiyet Yakalama (Recall/TPR) **`102 / 102 (%100.0)`**, Yanlış Alarm Oranı (FPR) **`0 / 18 (%0.0)`**, Birleşik Top-3 **`111 / 120 (%92.5)`**, Birleşik Top-3 Aile **`112 / 120 (%93.3)`**.
- **Otomatik Yazılım Birim Testleri (`test_agent.py`):** **`50 / 50` geçti (`0.45 sn`)**.

### B. Donmuş 23-CWE Testi (`test`, `n=76`) — Taban (`qwen2.5:7b`) vs Teslim (`FT-v4` + `vulndb/` `10.385`)

| Yöntem (`test`, `n=76`, 23 CWE, `%0.0` Sızıntı) | Top-1 (23 CWE) | Top-3 (23 CWE) | Top-1 Aile | Top-3 Aile |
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
| **5c. Agentic AI + Hibrit RAG + Hakem (Teslim: `FT-v4` + v4)** | **%75.0 (+19.7)** | **%88.2 (+15.8)** | **%78.9 (+18.4)** | **%89.5 (+13.2)** |
| *Ek Karşılaştırma:* RAG + LLM (`qwen2.5-coder:7b` + v1, kod-özel) | %61.8 | %72.4 | %71.1 | %77.6 |

- **Betik, Web & Uygulama Dilleri (`n=68`):** **`%77.9` Top-1 · `%89.7` Top-3 · `%79.4` Top-1 Aile · `%89.7` Top-3 Aile** (`0` kaçırılan açık, `14.64 sn/kod`).
- **Kaynak Bazlı Kırılım (`n=76`):** Standart 4 benchmark (`n=47`) **`%83.0` Top-1 / `%89.4` Top-3**; gerçek üretim `CVEfixes` (`n=29`) **`%62.1` Top-1 (`+24.2`) / `%86.2` Top-3 (`+31.0`) / `%89.7` Top-3 Aile (`+31.1`)**.
- **Ablasyonlar:** `FT-v2` (gürültülü BigVul/DiverseVul + çeldirici: `%64.5` T1 / `%77.6` T3), `FT-v3` (tekrarsız Aşama-2: `%72.4` / `%80.3`) ve `FT-v5` (`ckpt-201`, 3. ardışık turda hafif aşırı-güvenli kayma: `%75.0` / `%82.9`) elenmiş; tüm ölçütlerde en yüksek dengeyi veren **`FT-v4` + `vulndb/` `10.385` + MITRE Hakem** teslim sürümü olarak seçilmiştir.

---

## 6. Dosya Özeti

- `ortak.py` : 23-sınıf CWE eşlemesi, yerel model seçimi (`kod-analiz-ft`, `qwen3-emb-06b`), 11-dil tespiti ve yorum temizleyici
- `veri_hazirla.py` & `sizinti_kontrol.py` : Sızıntısız veri hazırlama ve tüm `120` test örneği + `vulndb/` (`10.385` vektör) için 5 adımlı `%0.0` sızıntı doğrulaması
- `rag_motoru.py` : `qwen3-emb-06b` (`np.dot`) + `Rich-BM25` hibrit araması (`hybrid_w=0.30`, `knn_k=13`, `prior_pow=0.45`), MITRE CWE Hakemi promptu ve LLM kod analizi
- `agent.py` & `agent_araclari.py` : Salt okunur araç döngüsü, Python AST `B1` doğrulaması, 4-sinyalli Condorcet RRF (`2.2/0.9/1.7/1.2`) + MITRE CWE Hakemi ve kanıtlı rapor
- `rag_servis.py`, `openwebui_kb/`, `Modelfile` : Open WebUI (Seçenek A Flask & Seçenek B Knowledge) teslim dosyaları
- `ornek_kodlar/` (`12` dosya), `kor_test_32.json` (`32` kör örnek), `toplu_test.py` : 11 dilli `120` örneklik birleşik değerlendirme ve canlı demo paketi
- `demo.py` / `degerlendir.py` / `degerlendir_ajan.py` / `rapor.py` / `test_agent.py` (`50` birim testi) : CLI deneme, kıyaslama ve doğrulama betikleri
