import datetime
import html
import json
import os
import re
import sqlite3
import threading
import time
import urllib.request
from collections import Counter

import numpy as np
from flask import Flask, jsonify, render_template, request

from agent import analiz_et, iz_ozeti
from ortak import (
    CWE_AILE,
    DB_KLASOR,
    UZANTI_DIL,
    VARSAYILAN_EMB,
    VARSAYILAN_LLM,
    cwe_bilgileri_yukle,
    dil_bul,
    kanonik_yap,
)
from rag_motoru import HIBRIT_AGIRLIK, KNN_OY_SAYISI, ONCELIK_US, VulnRAG

PROJE_DIZINI = os.path.dirname(os.path.abspath(__file__))
GECMIS_DB = os.environ.get("ARAYUZ_GECMIS_DB", "").strip() or os.path.join(PROJE_DIZINI, "tarama_gecmisi.db")
HOST = os.environ.get("ARAYUZ_HOST", "127.0.0.1").strip() or "127.0.0.1"
PORT = int(os.environ.get("ARAYUZ_PORT", "8500"))
TARAMA_KILIDI = threading.Lock()

ORNEK_VITRIN = [
    ("guvenli_sorgu.py", "Güvenli SQLite (Python)", "Python"),
    ("komut_calistirma.py", "Komut Enjeksiyonu — AST (Python)", "Python"),
    ("sql_injection.php", "SQL Injection (PHP)", "PHP"),
    ("buffer_overflow.c", "Buffer Overflow (C)", "C"),
    ("path_traversal.java", "Path Traversal (Java)", "Java"),
    ("xss_dom.js", "DOM XSS (JavaScript)", "JavaScript"),
    ("sql_enjekte.go", "SQL Injection (Go)", "Go"),
    ("marshal_yukle.rb", "Unsafe Deserialization (Ruby)", "Ruby"),
    ("xxe_xml.cs", "XXE Injection (C#)", "C#"),
    ("kabuk_enjekte.sh", "Shell Command Injection (Shell)", "Shell"),
    ("komut_enjekte.ts", "Command Injection (TypeScript)", "TypeScript"),
    ("guvenli_kopya.cpp", "Güvenli Sınır Kontrolü (C++)", "C++"),
]

AILE_ETIKETLERI = {
    "injection": "Enjeksiyon (Injection)",
    "xss": "Siteler Arası Betik (XSS)",
    "path": "Dosya Yolu Geçişi (Path Traversal)",
    "memory": "Bellek Güvenliği (Memory Safety)",
    "auth": "Kimlik Doğrulama & Yetki (AuthZ/AuthN)",
    "crypto": "Kriptografi & Gizli Bilgi (Crypto/Secrets)",
    "deser": "Güvensiz Serileştirme / XXE",
    "ssrf": "Sunucu Taraflı İstek Sahteciliği (SSRF)",
    "race": "Yarış Durumu (Race Condition)",
    "info": "Bilgi İfşası (Information Exposure)",
    "input": "Girdi Doğrulama & Sayısal Sınırlar",
}


def izinli_arayuz_originleri():
    varsayilan = {
        f"http://127.0.0.1:{PORT}",
        f"http://localhost:{PORT}",
    }
    ek = os.environ.get("ARAYUZ_ALLOWED_ORIGINS", "").strip()
    if ek:
        for o in ek.split(","):
            temiz = o.strip().rstrip("/")
            if temiz and temiz != "*":
                varsayilan.add(temiz)
    return varsayilan


class TasinabilirVulnRAG(VulnRAG):
    """vulndb/vektorler.npz + kayitlar.json üzerinden SQLite kilidi olmadan 10.385 vektörü yükler."""

    def __init__(self, db_klasor=DB_KLASOR, llm_model=VARSAYILAN_LLM, emb_model=VARSAYILAN_EMB):
        self.llm_model = llm_model
        self.emb_model = emb_model
        self.cwe_isim, self.cwe_aciklama = cwe_bilgileri_yukle()

        npz_yol = os.path.join(db_klasor, "vektorler.npz")
        json_yol = os.path.join(db_klasor, "kayitlar.json")
        if os.path.exists(npz_yol) and os.path.exists(json_yol):
            ham_vektorler = np.load(npz_yol)["embeddings"]
            with open(json_yol, encoding="utf-8") as f:
                yedek = json.load(f)
            kayit_ayar = yedek.get("config") or {}
            self.kod_docs = yedek["documents"]
            self.kod_meta = yedek["metadatas"]

            m = np.array(ham_vektorler, dtype=np.float32)
            norm = np.linalg.norm(m, axis=1, keepdims=True)
            norm[norm == 0] = 1.0
            self.vektorler = m / norm
            self.kod_diller = np.array([meta.get("lang", "") for meta in self.kod_meta])
            self.use_instr = bool(kayit_ayar.get("use_instr", "qwen3" in (self.emb_model or "").lower()))
            self.hybrid_w = float(kayit_ayar.get("hybrid_w", HIBRIT_AGIRLIK))
            self.knn_k = int(kayit_ayar.get("knn_k", KNN_OY_SAYISI))
            self.prior_pow = float(kayit_ayar.get("prior_pow", ONCELIK_US))
            self.cwe_sayim = Counter(
                kanonik_yap(meta["cwes"].split(",")[0])
                for meta in self.kod_meta
                if meta.get("cwes")
            )
            self._tfidf_kur()
        else:
            super().__init__(db_klasor=db_klasor, llm_model=llm_model, emb_model=emb_model)


def gecmis_db_hazirla():
    db_dizin = os.path.dirname(os.path.abspath(GECMIS_DB))
    if db_dizin:
        os.makedirs(db_dizin, exist_ok=True)
    with sqlite3.connect(GECMIS_DB) as con:
        con.execute(
            """
            CREATE TABLE IF NOT EXISTS taramalar (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tarih TEXT NOT NULL,
                dosya_adi TEXT NOT NULL,
                dil TEXT NOT NULL,
                durum TEXT NOT NULL,
                birincil_cwe TEXT NOT NULL,
                birincil_cwe_adi TEXT NOT NULL,
                arac_izi TEXT NOT NULL,
                sure_sn REAL NOT NULL,
                veri_json TEXT NOT NULL
            )
            """
        )


app = Flask(__name__, template_folder=os.path.join(PROJE_DIZINI, "templates"))
app.config["MAX_CONTENT_LENGTH"] = 512 * 1024
app.config["TEMPLATES_AUTO_RELOAD"] = True

print("KodAnaliz arayüz servisi başlatılıyor (vulndb yükleniyor)...")
rag = TasinabilirVulnRAG(
    db_klasor=os.path.join(PROJE_DIZINI, "vulndb"),
    llm_model=VARSAYILAN_LLM,
    emb_model=VARSAYILAN_EMB,
)
gecmis_db_hazirla()
CVE_INDEKSI = {
    m.get("cve"): (belge, m)
    for belge, m in zip(rag.kod_docs, rag.kod_meta)
    if isinstance(m, dict) and m.get("cve")
}
print(f"KodAnaliz hazır! Yüklenen hibrit RAG vektörü: {len(rag.kod_docs)}")


@app.before_request
def yerel_istek_korumasi():
    if request.method in ("POST", "DELETE", "PUT", "PATCH"):
        origin = (request.headers.get("Origin") or "").strip().rstrip("/")
        if origin and origin not in izinli_arayuz_originleri():
            return jsonify({"hata": "İzin verilmeyen Origin başlığı reddedildi."}), 403


@app.after_request
def guvenlik_basliklari_ekle(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    return resp


def _satir_numaralarini_cikar(rapor, toplam_satir):
    bulunan = set()
    for baslik in re.findall(
        r"\*\*(?:Dosya ve satır|Kaynak kanıtı|Çağrı yolu[^*]*):\*\*([^\n]+)",
        rapor or "",
    ):
        for s1, s2 in re.findall(r":(\d+)(?:-(\d+))?", baslik):
            bas = int(s1)
            son = int(s2) if s2 else bas
            for n in range(bas, son + 1):
                if 1 <= n <= max(toplam_satir, 1):
                    bulunan.add(n)
    return sorted(bulunan)


def _alan_yakala(rapor, etiketler):
    for etk in etiketler:
        m = re.search(rf"\*\*{etk}:\*\*\s*([^\n]+)", rapor or "")
        if m:
            return html.unescape(m.group(1).strip())
    return ""


def _fixed_code_cikar(rapor):
    m = re.search(
        r"\*\*Fixed Code \(test edilmedi\):\*\*\s*(`{3,})[^\n]*\n([\s\S]*?)\n\1",
        rapor or "",
    )
    if m:
        return m.group(2).strip("\r\n")
    return ""


def _durum_bilgisi(durum_kodu):
    harita = {
        "bulgu": {
            "etiket": "DOĞRULANMIŞ BULGU",
            "alt_etiket": "Python AST veri akışı ve araç kanıtıyla doğrulandı",
            "seviye": "critical",
            "guven_kademesi": "Kademe 1 · Deterministik AST Bulgusu (bulgu)",
        },
        "aday_ajan": {
            "etiket": "AÇIK ADAYI (SATIR KANITLI)",
            "alt_etiket": "Kaynak satır alıntısı kod_oku aracıyla birebir doğrulandı",
            "seviye": "high",
            "guven_kademesi": "Kademe 2 · Satır Kanıtlı Ajan Adayı (aday_ajan)",
        },
        "aday_yedek": {
            "etiket": "AÇIK ADAYI (HİBRİT RAG + LLM)",
            "alt_etiket": "Tek-turlu 4-sinyalli RRF + MITRE Hakemi analizi",
            "seviye": "medium",
            "guven_kademesi": "Kademe 3 · Tek-Turlu Hibrit Yedek Adayı (aday_yedek)",
        },
        "bulgu_yok": {
            "etiket": "GÜVENLİ · BULGU YOK",
            "alt_etiket": "Okunan kod kapsamında güvenlik açığı tespit edilmedi",
            "seviye": "safe",
            "guven_kademesi": "Temiz · Okunmuş Kapsam Doğrulandı (bulgu_yok)",
        },
        "kanit_yetersiz": {
            "etiket": "KANIT YETERSİZ (FAIL-CLOSED)",
            "alt_etiket": "Kanıtsız güvenli kararı engellendi; manuel inceleme önerilir",
            "seviye": "neutral",
            "guven_kademesi": "Fail-Closed Koruma (kanit_yetersiz)",
        },
    }
    return harita.get(durum_kodu, harita["kanit_yetersiz"])


def rapor_ayristir(kod, rapor, sonuc, sure_sn, dosya_adi=""):
    durum_kodu = sonuc.get("durum", "kanit_yetersiz")
    bilgi = _durum_bilgisi(durum_kodu)
    satirlar = (kod or "").replace("\r\n", "\n").splitlines()
    cweler = list(sonuc.get("cweler") or [])
    birincil_cwe = cweler[0] if cweler else ""
    birincil_ad = rag.cwe_isim.get(birincil_cwe, "") if birincil_cwe else ""
    birincil_aciklama = rag.cwe_aciklama.get(birincil_cwe, "") if birincil_cwe else ""
    ham_aile = str(CWE_AILE.get(birincil_cwe, "")) if birincil_cwe else ""
    aile_etiketi = AILE_ETIKETLERI.get(ham_aile, ham_aile.upper() if ham_aile else "—")

    alternatifler = [
        {"cwe": c, "ad": rag.cwe_isim.get(c, "")}
        for c in cweler[1:]
    ]

    kanit_satirlari = _satir_numaralarini_cikar(rapor, len(satirlar))
    gerekce = _alan_yakala(rapor, ["Gerekçe", "Modelin gerekçesi"])
    cagri_yolu = _alan_yakala(rapor, [r"Çağrı yolu \(doğrudan girdi → hedef\)", "Çağrı yolu"])
    kanit_duzeyi = _alan_yakala(rapor, ["Kanıt düzeyi"]) or bilgi["guven_kademesi"]
    duzeltme_onerisi = _alan_yakala(rapor, ["Düzeltme önerisi"])
    kapsam = _alan_yakala(rapor, ["Gözlemlenen satırlar"]).replace("`", "")
    fixed_code = _fixed_code_cikar(rapor)
    arac_izi = iz_ozeti(sonuc)

    rag_referanslari = []
    for sira, o in enumerate((sonuc.get("ornekler") or [])[:5], 1):
        cve_id = o.get("cve", "")
        db_kod, db_meta = CVE_INDEKSI.get(cve_id, ("", {}))
        ref_kod = (o.get("kod") or db_kod or "")[:1400]
        ref_fixed = (o.get("fixed") or db_meta.get("fixed") or "")[:1400]
        ref_diff = (o.get("diff") or db_meta.get("diff") or "")[:1400]
        rag_referanslari.append({
            "sira": sira,
            "cve": cve_id,
            "dil": o.get("lang", "") or db_meta.get("lang", ""),
            "cweler": o.get("cwes", []),
            "cwe_isimleri": o.get("cwe_names", "") or db_meta.get("cwe_names", ""),
            "skor": round(float(o.get("skor", 0.0)), 3),
            "kod": ref_kod,
            "fixed": ref_fixed,
            "diff": ref_diff,
        })

    tarih_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    dil = sonuc.get("dil") or dil_bul(kod, dosya_adi)

    return {
        "tarih": tarih_str,
        "dosya_adi": dosya_adi or f"kod_analizi.{_varsayilan_uzanti(dil)}",
        "dil": dil,
        "satir_sayisi": len(satirlar),
        "durum": durum_kodu,
        "durum_etiket": bilgi["etiket"],
        "durum_alt_etiket": bilgi["alt_etiket"],
        "seviye": bilgi["seviye"],
        "guven_kademesi": bilgi["guven_kademesi"],
        "birincil_cwe": birincil_cwe,
        "birincil_cwe_adi": birincil_ad,
        "birincil_cwe_ozet": birincil_aciklama,
        "cwe_ailesi": aile_etiketi,
        "alternatif_cweler": alternatifler,
        "adimlar": list(sonuc.get("adimlar") or []),
        "arac_izi": arac_izi,
        "hakem_calisti": bool(sonuc.get("hakem_calisti", False)),
        "hakem_sure_sn": round(float(sonuc.get("hakem_sure_sn", 0.0)), 2),
        "sure_sn": round(float(sure_sn), 2),
        "kapsam": kapsam or f"1-{max(len(satirlar), 1)}",
        "kanit_satirlari": kanit_satirlari,
        "gerekce": gerekce,
        "cagri_yolu": cagri_yolu.replace("`", ""),
        "kanit_duzeyi": kanit_duzeyi,
        "duzeltme_onerisi": duzeltme_onerisi,
        "fixed_code": fixed_code,
        "kod": kod,
        "ham_rapor": rapor,
        "rag_referanslari": rag_referanslari,
        "llm_model": rag.llm_model,
        "emb_model": rag.emb_model,
    }


def _varsayilan_uzanti(dil):
    ters = {v: k.lstrip(".") for k, v in UZANTI_DIL.items()}
    return ters.get(dil, "txt")


def _http_kontrol(url, timeout=1.5, headers=None):
    try:
        req = urllib.request.Request(url, headers=headers or {})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status == 200, r.read().decode("utf-8", errors="replace")
    except Exception:
        return False, ""


@app.route("/")
def ana_sayfa():
    return render_template("index.html")


@app.route("/api/ornekler")
def ornekleri_listele():
    ornek_klasor = os.path.join(PROJE_DIZINI, "ornek_kodlar")
    liste = []
    for dosya, baslik, dil in ORNEK_VITRIN:
        tam = os.path.join(ornek_klasor, dosya)
        if os.path.exists(tam):
            with open(tam, encoding="utf-8") as f:
                icerik = f.read()
            liste.append({
                "dosya_adi": dosya,
                "baslik": baslik,
                "dil": dil,
                "kod": icerik,
            })
    return jsonify({"ornekler": liste})


@app.route("/api/durum")
def sistem_durumu():
    ollama_ok, tags_raw = _http_kontrol("http://127.0.0.1:11434/api/tags")
    ps_ok, ps_raw = _http_kontrol("http://127.0.0.1:11434/api/ps")
    webui_ok, _ = _http_kontrol("http://127.0.0.1:3000")
    rag_api_ok, _ = _http_kontrol("http://127.0.0.1:8000/")

    yuklu_modeller = []
    if ollama_ok and tags_raw:
        try:
            yuklu_modeller = [m.get("name", "") for m in (json.loads(tags_raw).get("models") or [])]
        except Exception:
            yuklu_modeller = []

    bellekteki_modeller = []
    if ps_ok and ps_raw:
        try:
            for m in json.loads(ps_raw).get("models") or []:
                bellekteki_modeller.append({
                    "name": m.get("name", ""),
                    "size_vram_mb": round(float(m.get("size_vram", 0)) / (1024 * 1024), 1),
                    "context_length": m.get("context_length", 0),
                })
        except Exception:
            bellekteki_modeller = []

    dil_dagilimi = Counter(str(d) for d in rag.kod_diller).most_common(11)

    return jsonify({
        "durum": "hazir",
        "ollama_aktif": ollama_ok,
        "open_webui_aktif": webui_ok,
        "rag_api_aktif": rag_api_ok,
        "llm_model": rag.llm_model,
        "emb_model": rag.emb_model,
        "yuklu_modeller": yuklu_modeller,
        "bellekteki_modeller": bellekteki_modeller,
        "vektor_sayisi": len(rag.kod_docs),
        "cwe_sinif_sayisi": len(CWE_AILE),
        "desteklenen_dil_sayisi": 11,
        "hibrit_agirlik": rag.hybrid_w,
        "knn_k": rag.knn_k,
        "prior_pow": rag.prior_pow,
        "dil_dagilimi": [{"dil": d, "sayi": s} for d, s in dil_dagilimi],
    })


@app.route("/api/analiz", methods=["POST"])
def analiz_istegi():
    if not request.is_json:
        return jsonify({"hata": "Content-Type 'application/json' olmalıdır."}), 415
    veri = request.get_json(silent=True)
    if not isinstance(veri, dict):
        return jsonify({"hata": "Geçersiz JSON isteği."}), 400

    kod = veri.get("kod")
    if not isinstance(kod, str) or not kod.strip():
        return jsonify({"hata": "Analiz edilecek kaynak kodu boş olamaz."}), 400
    if len(kod.encode("utf-8")) > 256 * 1024:
        return jsonify({"hata": "Kaynak kodu boyutu 256 KB sınırını aşıyor."}), 400

    dosya_adi = os.path.basename((veri.get("dosya_adi") or "").strip())[:120]
    dil_ipucu = (veri.get("dil") or "").strip()
    if dil_ipucu.lower() in ("", "auto", "otomatik"):
        dil_ipucu = dil_bul(kod, dosya_adi) if dosya_adi else ""
        if dil_ipucu == "Kod":
            dil_ipucu = ""

    with TARAMA_KILIDI:
        t0 = time.perf_counter()
        rapor, sonuc = analiz_et(rag, kod, dil_ipucu=dil_ipucu, max_tok=1100)
        sure = time.perf_counter() - t0

    ayrinti = rapor_ayristir(kod, rapor, sonuc, sure, dosya_adi=dosya_adi)

    with sqlite3.connect(GECMIS_DB) as con:
        cur = con.execute(
            """
            INSERT INTO taramalar (
                tarih, dosya_adi, dil, durum, birincil_cwe,
                birincil_cwe_adi, arac_izi, sure_sn, veri_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ayrinti["tarih"],
                ayrinti["dosya_adi"],
                ayrinti["dil"],
                ayrinti["durum"],
                ayrinti["birincil_cwe"] or "—",
                ayrinti["birincil_cwe_adi"] or "Bulgu Yok",
                ayrinti["arac_izi"],
                ayrinti["sure_sn"],
                json.dumps(ayrinti, ensure_ascii=False),
            ),
        )
        ayrinti["id"] = cur.lastrowid

    return jsonify(ayrinti)


@app.route("/api/gecmis", methods=["GET"])
def gecmis_listele():
    with sqlite3.connect(GECMIS_DB) as con:
        con.row_factory = sqlite3.Row
        satirlar = con.execute(
            """
            SELECT id, tarih, dosya_adi, dil, durum, birincil_cwe,
                   birincil_cwe_adi, arac_izi, sure_sn
            FROM taramalar
            ORDER BY id DESC
            LIMIT 50
            """
        ).fetchall()
    return jsonify({"kayitlar": [dict(s) for s in satirlar]})


@app.route("/api/gecmis/<int:kayit_id>", methods=["GET"])
def gecmis_detay(kayit_id):
    with sqlite3.connect(GECMIS_DB) as con:
        satir = con.execute(
            "SELECT id, veri_json FROM taramalar WHERE id = ?",
            (kayit_id,),
        ).fetchone()
    if not satir:
        return jsonify({"hata": "Kayıt bulunamadı."}), 404
    veri = json.loads(satir[1])
    veri["id"] = satir[0]
    return jsonify(veri)


@app.route("/api/gecmis/<int:kayit_id>", methods=["DELETE"])
def gecmis_sil(kayit_id):
    with sqlite3.connect(GECMIS_DB) as con:
        con.execute("DELETE FROM taramalar WHERE id = ?", (kayit_id,))
    return jsonify({"silindi": kayit_id})


if __name__ == "__main__":
    print(f"KodAnaliz Yerel Web Arayüzü: http://{HOST}:{PORT}")
    app.run(host=HOST, port=PORT, threaded=True)
