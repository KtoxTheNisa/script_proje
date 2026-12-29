# How to Implement & Embed RAG (Ollama & Ubuntu WSL Tutorial)

**Gazi Üniversitesi — CENG367 (Scripting Languages) & CENG472 (Secure Coding)**  
**Öğretim Üyesi:** Dr. Öğr. Üyesi Uraz Yavanoğlu  
**Grup No:** 8 · **Proje Ekibi:** Nisanur Çelebi (`24118080069`) · Umida Salyyeva (`23118080411`) · Zülal Güneş (`23118080789`)  
**GitHub Deposu:** https://github.com/KtoxTheNisa/script_proje · **Lisans:** MIT License ([LICENSE](LICENSE))

Bu kılavuz; **`rag.zip`** teslim paketinin veya GitHub deposunun **Ubuntu WSL2** ve **Windows** üzerinde tamamen yerel/çevrimdışı (offline) olarak nasıl kurulacağını, **Ollama ile RAG vektörlerinin nasıl embed edileceğini (`vektor_kaydet.py`)**, servisin nasıl çalıştırılacağını ve gerçek örnek çıktılarını adım adım anlatır.

---

## 1. Paket İçeriği (`rag.zip`)

`rag.zip` açıldığında kendi başına çalışabilen tüm kodlar, örnekler, doğrulama betikleri ve taşınabilir hibrit RAG vektör deposu hazırdır:

```text
rag/
├── HOW_TO_IMPLEMENT.md          # Bu kurulum, RAG embedding ve örnek çalıştırma rehberi
├── README.md                    # Proje özeti, grup bilgileri ve değerlendirme sonuçları
├── LICENSE                      # MIT Lisansı
├── requirements.txt             # Yalnızca 4 temel paket (chromadb, ollama, numpy, flask)
├── Modelfile.ft                 # QLoRA FT-v4 (kod-analiz-ft) Ollama tanımı
├── Modelfile.qwen3emb           # Qwen3-Embedding-0.6B (qwen3-emb-06b) Ollama tanımı
├── Modelfile                    # Open WebUI Knowledge seçeneği için model tanımı
├── baslat.sh / baslat.bat       # Ubuntu WSL (Linux) ve Windows tek komut başlatıcıları
├── ortak.py                     # Yerel Ollama istemcisi (loopback), CWE taksonomisi, dil tespiti
├── vektor_kaydet.py             # Ollama ile RAG embedding oluşturucu (ChromaDB + .npz)
├── rag_motoru.py                # Hibrit RAG (0.70 np.dot + 0.30 Rich-BM25) + kNN oylaması
├── agent.py                     # Bounded read-only ajan döngüsü + MITRE CWE Hakemi + fail-closed
├── agent_araclari.py            # 4 salt-okunur araç (kod_oku, sembol_ara, cagrilari_incele, rag_ornek_ara)
├── arayuz_servis.py             # Bağımsız yerel web arayüzü (127.0.0.1:8500, SQLite geçmiş, Markdown/JSON)
├── templates/index.html         # Yerel web arayüzü şablonu (harici CDN/internet gerektirmez)
├── rag_servis.py                # OpenAI-uyumlu Flask API (Bearer key, loopback 127.0.0.1, dar CORS)
├── demo.py                      # Terminalden tek dosya veya toplu analiz aracı
├── sizinti_kontrol.py           # Set-bazlı veri sızıntısı denetimi
├── toplu_test.py / rapor.py     # 120 örneklik birleşik rapor ve grup bazlı metrik tabloları
├── test_agent.py                # 54 otomatik yazılım ve güvenlik birim testi
├── 1000.csv                     # Resmi MITRE CWE kataloğu
├── veri_cokdilli.json           # Çekirdek veri bölmesi (kb: 1.062, train: 287, test: 76)
├── kor_test_32.json             # 11 dilli dengeli güvenli/zafiyetli kör test (32 örnek)
├── vulndb/                      # Hazır 10.385 vektörlü taşınabilir hibrit RAG deposu
│   ├── vektorler.npz            # 10.385 x 1024 L2-normalize embedding matrisi
│   └── kayitlar.json            # Belgeler, CWE/CVE/yama üstverileri ve hibrit ayarlar
├── ornek_kodlar/                # 11 programlama dilinden 12 hazır demo dosyası
├── openwebui_kb/                # Open WebUI Knowledge için 16 kategori Markdown dosyası
└── dogrulama/                   # val_v3_clean.jsonl, val80 sonuçları ve val_dogrula.py
```

> **Not:** `rag.zip`, GitHub'ın 100 MB tek dosya sınırına uymak için taşınabilir `vulndb/vektorler.npz` + `vulndb/kayitlar.json` (10.385 vektörün tamamı) ikilisini içerir; `rag_motoru.py` bu ikiliyi ek ChromaDB veritabanına gerek kalmadan doğrudan yükler. Depo kökündeki `vulndb/chroma.sqlite3` dosyasıyla da birebir uyumludur.

---

## 2. Kurulum: Ubuntu WSL2 ve Windows

### 2.1. Ubuntu WSL2 Üzerinde Kurulum

```bash
# 1) Paket dizinini açın (veya GitHub deposunu klonlayın)
git clone https://github.com/KtoxTheNisa/script_proje.git && cd script_proje
# veya teslim paketiyle:
# unzip rag.zip -d rag_proje && cd rag_proje

# 2) Python 3 sanal ortamı kurun ve bağımlılıkları yükleyin (PyTorch gerekmez)
sudo apt update && sudo apt install -y python3 python3-venv python3-pip curl unzip
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt

# (Tamamen internetsiz kurulum için önceden indirilmiş wheel diziniyle:)
# pip install --no-index --find-links ./wheels -r requirements.txt
```

### 2.2. Ollama Kurulumu (Ubuntu WSL2)

```bash
# 1) Ubuntu WSL içinde Ollama kurun (veya Windows'taki Ollama'yı kullanın)
curl -fsSL https://ollama.com/install.sh | sh

# 2) Ollama'yı yalnızca yerel loopback adresinde ve bulutsuz başlatın
export OLLAMA_HOST="127.0.0.1:11434"
export OLLAMA_NO_CLOUD=1
# GPU yoksa yalnızca CPU için şu satırı ekleyin:
# export OLLAMA_NUM_GPU=0

ollama serve &
sleep 3
ollama --version
```

> **WSL2 İpucu:** Eğer Ollama zaten Windows tarafında çalışıyorsa, WSL2 `mirrored` ağ modunda `http://127.0.0.1:11434` üzerinden doğrudan erişebilirsiniz. Bu projede `ortak.py` güvenlik gereği yalnızca loopback adreslerine (`127.0.0.1`, `localhost`, `::1`) izin verir.

### 2.3. Windows PowerShell Üzerinde Kurulum

```powershell
git clone https://github.com/KtoxTheNisa/script_proje.git; Set-Location .\script_proje
# veya teslim paketiyle:
# Expand-Archive -Path .\rag.zip -DestinationPath .\rag_proje -Force; Set-Location .\rag_proje
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

---

## 3. Yerel Ollama Modellerini Tanımlama

### Seçenek A: Eğitilmiş Üretim Modelleri (`FT-v4`, %100 Çevrimdışı Çalışma — Önerilen)

GitHub 100 MB dosya sınırı nedeniyle iki `.gguf` dosyası hem **HuggingFace** hem **Google Drive** üzerinden tek seferlik indirmeye açıktır:
- **HuggingFace:** https://huggingface.co/peachyogurt/kod-analiz-ft-v4-gguf
- **Google Drive Yedek:** https://drive.google.com/drive/folders/1R3ZeOWgMjpyU3OHlrDjVDCBnAz-Zfg7I

```bash
# 1) İki GGUF dosyasını proje köküne indirin (veya Google Drive / USB'den kopyalayın):
curl -L -o kod-analiz-ft-v4_Q4_K_M.gguf \
  https://huggingface.co/peachyogurt/kod-analiz-ft-v4-gguf/resolve/main/kod-analiz-ft-v4_Q4_K_M.gguf
curl -L -o Qwen3-Embedding-0.6B-Q8_0.gguf \
  https://huggingface.co/peachyogurt/kod-analiz-ft-v4-gguf/resolve/main/Qwen3-Embedding-0.6B-Q8_0.gguf

# 2) Bu adımdan sonra interneti tamamen kapatıp %100 offline olarak Ollama'ya aktarın:
ollama create kod-analiz-ft -f Modelfile.ft
ollama create qwen3-emb-06b -f Modelfile.qwen3emb
ollama list
```

### Seçenek B: GGUF Olmadan Hızlı Taban Model Kurulumu (İnternetli İlk Kurulum)

GGUF dosyalarına erişmeden aynı RAG boru hattını standart açık kaynak modellerle denemek için:

```bash
ollama pull qwen2.5:7b
ollama pull qwen3-embedding:0.6b    # veya: ollama pull mxbai-embed-large

# Çalıştırırken ortam değişkenleriyle modeli seçin:
export LLM_MODEL="qwen2.5:7b"
export EMB_MODEL="qwen3-embedding:0.6b"
```

---

## 4. Tutorial: Ollama / Ubuntu WSL'de RAG Nasıl Embed Edilir?

Sistemde **hibrit RAG** iki bileşenden oluşur:
1. **Yoğun Vektör (Dense Embedding):** `qwen3-emb-06b` (1024 boyut, 32K bağlam) ile üretilen L2-normalize vektörler üzerinde kosinüs benzerliği (`np.dot`, ağırlık `0.70`).
2. **Sözcüksel Arama (Lexical Rich-BM25):** `rag_motoru.py` içinde `camelCase`/`snake_case` alt parçaları ve `obj.method` çağrı bigramları üzerinde çalışan BM25 puanlaması (ağırlık `0.30`).

### 4.1. Hazır 10.385 Vektörlü İndeksi Doğrudan Kullanma

`rag.zip` içindeki `vulndb/vektorler.npz` + `vulndb/kayitlar.json` dosyaları **10.385** temiz çiftli (zafiyet + yama) kaydın hazır embedding'lerini içerir. Ek embed işlemine gerek kalmadan doğrudan doğrulayabilirsiniz:

```bash
python3 -c "from rag_motoru import VulnRAG; r = VulnRAG(); print('Yüklü vektör:', r.vektorler.shape)"
# Çıktı: Yüklü vektör: (10385, 1024)
```

### 4.2. Sıfırdan RAG Embed Etme (`vektor_kaydet.py`)

Kendi ortamınızda (Ubuntu WSL veya Windows) `veri_cokdilli.json` içindeki `kb` kayıtlarını (`1.062` çekirdek kayıt) **sıfırdan Ollama ile embed edip** yeni bir ChromaDB koleksiyonu (`kod_kb`) ve taşınabilir `.npz` + `.json` yedeği oluşturmak için:

```bash
# Mevcut 10.385 vektörlü vulndb/ klasörünü korumak için önce yedekleyin:
cp -r vulndb vulndb_backup_10385

# Sıfırdan Ollama embedding çalıştırın (48'li paketler halinde):
python3 vektor_kaydet.py
```

`vektor_kaydet.py` içindeki adımlar:
1. **`ortak.yorumlari_temizle(kod)`:** Yorum ve docstring bloklarını temizler (prompt injection ve yorum yanlılığını önler).
2. **`ortak.embedding_metni_olustur(kod, dil)`:** `qwen3-emb-06b` için yönerge önekli kod metni oluşturur.
3. **`yerel_ollama().embed(model="qwen3-emb-06b", input=metinler)`:** Yerel Ollama HTTP uç noktası (`127.0.0.1:11434`) üzerinden 48'li batch'lerle 1024-boyutlu vektör üretir.
4. **`normalize_et(matris)`:** Her satırı L2 birim vektöre böler (`np.dot` = kosinüs benzerliği).
5. **Çift Kalıcı Kayıt:** Hem ChromaDB (`vulndb/chroma.sqlite3`, telemetri kapalı) hem taşınabilir `vulndb/vektorler.npz` + `vulndb/kayitlar.json` yazar.

> Deneme bittikten sonra 10.385 vektörlü üretim indeksine dönmek için: `rm -rf vulndb && mv vulndb_backup_10385 vulndb`

### 4.3. Kendi Kod Örneklerinizi RAG'a Embed Etme (Minimal Python Örneği)

Kendi özel zafiyet/yama çiftlerinizi Ubuntu WSL veya Windows'ta Ollama ile embed edip sorgulamak için minimal örnek:

```python
import numpy as np
import chromadb
from chromadb.config import Settings
from ortak import embedding_metni_olustur, yerel_ollama, VARSAYILAN_EMB

def l2_norm(v):
    arr = np.asarray(v, dtype=np.float32)
    return arr / (np.linalg.norm(arr, axis=-1, keepdims=True) + 1e-12)

ornekler = [
    {
        "id": "ozel-001",
        "lang": "Python",
        "cwes": "CWE-89",
        "vuln": 'cur.execute("SELECT * FROM users WHERE name = \'" + user + "\'")',
        "fixed": 'cur.execute("SELECT * FROM users WHERE name = ?", (user,))',
    },
]

istemci = yerel_ollama(60)
metinler = [embedding_metni_olustur(o["vuln"], o["lang"]) for o in ornekler]
vektorler = l2_norm(istemci.embed(model=VARSAYILAN_EMB, input=metinler)["embeddings"])

db = chromadb.PersistentClient(path="./ozel_vulndb", settings=Settings(anonymized_telemetry=False))
kol = db.get_or_create_collection("kod_kb")
kol.upsert(
    ids=[o["id"] for o in ornekler],
    documents=[o["vuln"] for o in ornekler],
    embeddings=vektorler.tolist(),
    metadatas=[{"lang": o["lang"], "cwes": o["cwes"], "fixed": o["fixed"]} for o in ornekler],
)
print("Embed edilen toplam kayıt:", kol.count())
```

### 4.4. Alternatif: Open WebUI Knowledge İçine RAG Embed Etme

Ayrı Python servisi yerine doğrudan Open WebUI'nin dahili Knowledge RAG'ını kullanmak isterseniz:
1. `ollama create kod-analiz -f Modelfile`
2. Open WebUI → **Admin Panel → Settings → Documents**: Embedding Engine = **Ollama**, Embedding Model = **`qwen3-emb-06b`**, Top K = `3`.
3. **Workspace → Knowledge → `+`**: `openwebui_kb/` klasöründeki 16 kategori `.md` dosyasını (gerekirse `python3 openwebui_paket_olustur.py` ile yeniden üretilebilir) yükleyip `kod-analiz` modeline bağlayın.

---

## 5. Servisleri Çalıştırma (Bağımsız Web Arayüzü & Open WebUI API)

### 5.1. Bağımsız Yerel Web Arayüzü (`127.0.0.1:8500` — Docker Gerektirmez)
```bash
# Ubuntu WSL / Linux veya Windows:
python3 arayuz_servis.py   # (Windows'ta: python arayuz_servis.py)
# Tarayıcıda açın: http://127.0.0.1:8500
```
Arayüzde 11 dildeki 12 hazır demo örneğini seçebilir, dosya yükleyebilir, kanıt satırlarını, `Analiz Özeti` tablosunu, önerilen düzeltmeyi (`Fixed Code`) ve getirilen `vulndb/` yama örneklerini inceleyip raporu `.md` / `.json` olarak indirebilirsiniz.

### 5.2. OpenAI-Uyumlu API & Open WebUI (`127.0.0.1:8000`)

Servis güvenlik gereği (`rag_servis.py`) varsayılan olarak yalnızca yerel **`127.0.0.1:8000`** üzerinde dinler, zorunlu **Bearer `RAG_API_KEY`** ister ve dar yerel CORS beyaz listesi uygular.

### Ubuntu WSL / Linux
```bash
export RAG_API_KEY="guclu-yerel-anahtar"
# Docker içindeki Open WebUI'dan erişim gerekiyorsa:
# export RAG_HOST="0.0.0.0"
bash baslat.sh
```

### Windows PowerShell
```powershell
$env:RAG_API_KEY = "guclu-yerel-anahtar"
# Docker içindeki Open WebUI için:
# $env:RAG_HOST = "0.0.0.0"
.\baslat.bat
```

### `curl` ile Canlı API Testi (Ubuntu WSL / Bash)
```bash
# 1) Model listesini kontrol edin
curl -s http://127.0.0.1:8000/v1/models \
  -H "Authorization: Bearer guclu-yerel-anahtar"

# 2) Kod analizi isteği gönderin
curl -s http://127.0.0.1:8000/v1/chat/completions \
  -H "Authorization: Bearer guclu-yerel-anahtar" \
  -H "Content-Type: application/json" \
  -d '{
    "model": "kod-analiz-rag",
    "messages": [
      {"role": "user", "content": "Bu Python kodunu incele:\n```python\nimport subprocess\nfrom flask import request\ndef run():\n    cmd = request.args.get(\"host\")\n    return subprocess.check_output(f\"ping -c 1 {cmd}\", shell=True)\n```"}
    ]
  }'
```

**Open WebUI Bağlantısı:** Admin Panel → Settings → Connections → OpenAI API → `+` → URL: `http://127.0.0.1:8000/v1` (Docker için `RAG_HOST=0.0.0.0` ile `http://host.docker.internal:8000/v1`), API Key: `RAG_API_KEY`, sohbetten **`kod-analiz-rag`** modelini seçin.

---

## 6. Örnek Çalıştırmalar ve Gerçek Çıktılar

### Örnek 1: Güvenli Python Kodu (`ornek_kodlar/guvenli_sorgu.py`)
```bash
python3 demo.py ornek_kodlar/guvenli_sorgu.py
```
İncelenen kod (parametreli SQLite sorgusu):
```python
cur = con.execute("SELECT id, username, role FROM users WHERE username = ?", (kullanici_adi,))
```
Gerçek çalışma sonucu (`sonuc_ornek_12.jsonl`, RTX 4060):
- **Durum:** `bulgu_yok` (*İncelenen kapsamda bulgu yok*)
- **Araç izi:** `['kod_oku']`
- **CWE:** `[]` (yanlış alarm yok) · **Süre:** `4.39 sn`

### Örnek 2: AST ile Doğrulanmış Zafiyet (`ornek_kodlar/komut_calistirma.py`)
```bash
python3 demo.py ornek_kodlar/komut_calistirma.py
```
İncelenen kod (Flask `request.args` → `subprocess.check_output(..., shell=True)`):
```python
hedef = request.args.get("host", "127.0.0.1")
cikti = subprocess.check_output(f"ping -c 1 {hedef}", shell=True, text=True)
```
Gerçek çalışma sonucu (`sonuc_ornek_12.jsonl`):
- **Durum:** `bulgu` (*Araçla doğrulanmış bulgu var — Python AST `B1` kanıtı*)
- **Araç izi:** `['kod_oku', 'cagrilari_incele']`
- **CWE:** `CWE-78` (OS Command Injection) + **`Fixed Code (test edilmedi)`** (`shell=False`, liste argümanı) · **Süre:** `11.01 sn`

### Örnek 3: Çok Dilli Zafiyet Analizi (`ornek_kodlar/sql_injection.php`)
```bash
python3 demo.py ornek_kodlar/sql_injection.php
```
Gerçek çalışma sonucu (`sonuc_ornek_12.jsonl`):
- **Durum:** `aday_ajan` (*Satır alıntısı `kod_oku` ile doğrulandı; ek inceleme uyarısıyla*)
- **Araç izi:** `['kod_oku']`
- **CWE:** `CWE-89` (SQL Injection; alternatif: `CWE-200`, `CWE-863`) + parametreli `mysqli_prepare` yaması · **Süre:** `19.38 sn`

### Örnek 4: Modelsiz Anında Doğrulama Komutları (2 Saniyede Çalışır)
```bash
# 1) 54 güvenlik & yazılım birim testi (fail-closed, path sandbox, CORS/loopback, CWE-22 kuralı)
python3 -m unittest -v test_agent.py
# -> Ran 54 tests in ~0.58s — OK

# 2) Set-bazlı veri sızıntısı kontrolü (CVE, MD5, Token Jaccard < 0.55)
python3 sizinti_kontrol.py
# -> [4] Aktif vulndb/ (10385) <-> test (76)         | CVE:0 | MD5:0 | Jaccard>=0.55:0 | Maks:0.462
# -> [5] Aktif vulndb/ (10385) <-> kor_test_32 (32)  | MD5:0 | Jaccard>=0.55:0 | Maks:0.467
# -> [5] Aktif vulndb/ (10385) <-> ornek_kodlar (12) | MD5:0 | Jaccard>=0.55:0 | Maks:0.370
# -> SONUÇ: Donmuş test kümesi (n=76): 0 CVE, 0 MD5, maks. Jaccard 0.545 (eşik 0.55 altında; vulndb maks. 0.462)

# 3) 120 örneklik birleşik özet ve güven kademesi dağılımı
python3 toplu_test.py rapor
# -> 1. Donmuş 23-CWE Testi (n=76): Top-1 75.0% | Top-3 86.8% | Aile-3 88.2%
# -> 2. 11-Dilli Kör Test  (n=32): 100.0% (FT-v1 şablonları hariç temiz 29/29 = 100.0%)
# -> 3. 11-Dilli Demo      (n=12): 100.0%
# -> TOPLAM (n=120): Sınıf/Güv 100.0% (FPR 0/18) | Top-1 84.2% | Top-3 91.7% | Aile-3 92.5%

# 4) Ara sürüm kıyaslaması (val80: FT-v1 vs FT-v4 vs FT-v5)
python3 dogrulama/val_dogrula.py
```

---

## 7. Sık Karşılaşılan Sorunlar (Ubuntu WSL & Windows)

- **`RAG_API_KEY ortam değişkeni ayarlanmalı`**: `rag_servis.py` kimlik doğrulamasız açılmayı fail-closed olarak engeller; önce `export RAG_API_KEY="..."` (PowerShell: `$env:RAG_API_KEY="..."`) tanımlayın.
- **Docker Open WebUI bağlantısı reddediliyor**: Varsayılan dinleme `127.0.0.1`'dir; Docker konteyneri için `RAG_HOST=0.0.0.0` ayarlayıp `http://host.docker.internal:8000/v1` kullanın.
- **Ollama bağlantı hatası**: `curl http://127.0.0.1:11434/api/tags` ile yerel Ollama'nın çalıştığını ve `kod-analiz-ft` ile `qwen3-emb-06b` modellerinin listelendiğini kontrol edin.
- **GPU belleği yetersiz / GPU yok**: `OLLAMA_NUM_GPU=0` ile tamamen CPU modunda (internetsiz `10/10` doğrulanmıştır) çalıştırabilirsiniz.
