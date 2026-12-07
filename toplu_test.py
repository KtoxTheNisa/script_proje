"""120 Örneklik Birleşik Ana Değerlendirme Paketi (76 donmuş 23-CWE + 32 11-dilli kör + 12 demo).

Kullanım:
  python toplu_test.py rapor      # Mevcut sonuç dosyalarından birleşik 120-örnek tablosunu basar
  python toplu_test.py calistir   # 32 kör + 12 demo testini çalıştırıp 76 donmuş testle birleştirir
"""

import json
import os
import sys
import time
from collections import Counter

from ortak import VARSAYILAN_EMB, VARSAYILAN_LLM, akraba_mi, kanonik_yap

sys.stdout.reconfigure(encoding="utf-8")

ORNEK_BEKLENEN = [
    ("ornek_kodlar/guvenli_sorgu.py", "Python", "Safe", []),
    ("ornek_kodlar/guvenli_kopya.cpp", "C++", "Safe", []),
    ("ornek_kodlar/komut_calistirma.py", "Python", "Vulnerable", ["CWE-78"]),
    ("ornek_kodlar/sql_injection.php", "PHP", "Vulnerable", ["CWE-89"]),
    ("ornek_kodlar/xss_dom.js", "JavaScript", "Vulnerable", ["CWE-79"]),
    ("ornek_kodlar/buffer_overflow.c", "C", "Vulnerable", ["CWE-787"]),
    ("ornek_kodlar/path_traversal.java", "Java", "Vulnerable", ["CWE-22"]),
    ("ornek_kodlar/komut_enjekte.ts", "TypeScript", "Vulnerable", ["CWE-78"]),
    ("ornek_kodlar/sql_enjekte.go", "Go", "Vulnerable", ["CWE-89"]),
    ("ornek_kodlar/marshal_yukle.rb", "Ruby", "Vulnerable", ["CWE-502"]),
    ("ornek_kodlar/xxe_xml.cs", "C#", "Vulnerable", ["CWE-611"]),
    ("ornek_kodlar/kabuk_enjekte.sh", "Shell", "Vulnerable", ["CWE-78"]),
]


def _jsonl_oku(yol):
    if not os.path.exists(yol):
        return []
    with open(yol, encoding="utf-8") as f:
        return [json.loads(s) for s in f if s.strip()]


def satir_degerlendir(r):
    """Tek bir test kaydını birleşik metriklerde (sinif, top1, top3, aile1, aile3) puanlar."""
    beklenen = r.get("beklenen", "Vulnerable")
    durum = r.get("durum", "")
    cweler = [kanonik_yap(c) for c in (r.get("cwe_ajan") or r.get("tahmin_cwe") or [])]
    gercek = [kanonik_yap(g) for g in (r.get("gercek") or r.get("gercek_cwe") or [])]

    if beklenen == "Safe":
        ok = durum == "bulgu_yok"
        return {"safe": True, "sinif": ok, "t1": ok, "t3": ok, "a1": ok, "a3": ok}

    yakalandi = durum in ("bulgu", "aday_ajan", "aday_yedek") and bool(cweler)
    t1 = yakalandi and cweler[0] in gercek
    t3 = yakalandi and any(c in gercek for c in cweler[:3])
    a1 = yakalandi and any(akraba_mi(cweler[0], g) for g in gercek)
    a3 = yakalandi and any(akraba_mi(c, g) for c in cweler[:3] for g in gercek)
    return {"safe": False, "sinif": yakalandi, "t1": t1, "t3": t3, "a1": a1, "a3": a3}


def ozet_hesapla(satirlar):
    n = len(satirlar)
    if not n:
        return None
    puanlar = [satir_degerlendir(r) for r in satirlar]
    safe_p = [p for p in puanlar if p["safe"]]
    vuln_p = [p for p in puanlar if not p["safe"]]
    return {
        "n": n,
        "n_safe": len(safe_p),
        "n_vuln": len(vuln_p),
        "sinif": sum(p["sinif"] for p in puanlar),
        "fp": sum(not p["sinif"] for p in safe_p),
        "tp": sum(p["sinif"] for p in vuln_p),
        "t1": sum(p["t1"] for p in puanlar),
        "t3": sum(p["t3"] for p in puanlar),
        "a1": sum(p["a1"] for p in puanlar),
        "a3": sum(p["a3"] for p in puanlar),
    }


def rapor_yazdir(test76_yol="sonuc_ajan_test.jsonl", kor32_yol="sonuc_kor_test_32.jsonl", ornek12_yol="sonuc_ornek_12.jsonl"):
    gruplar = [
        ("1. Donmuş 23-CWE Testi (test)", _jsonl_oku(test76_yol)),
        ("2. 11-Dilli Güvenli/Zafiyetli Kör Test", _jsonl_oku(kor32_yol)),
        ("3. 11-Dilli Demo Dosyaları (ornek_kodlar)", _jsonl_oku(ornek12_yol)),
    ]
    hepsi = [r for _, lst in gruplar for r in lst]
    if not hepsi:
        print("Henüz sonuç dosyası bulunamadı. Önce `python toplu_test.py calistir` çalıştırın.")
        return None

    print(f"=== BİRLEŞİK MASTER TEST RAPORU (n={len(hepsi)}, %0.0 Sızıntı, 11 Dil, 23 CWE + Güvenli) ===")
    print(f"{'Test Grubu':44}{'n':>5}{'Sınıf/Güv':>12}{'Top-1':>10}{'Top-3':>10}{'Aile-1':>10}{'Aile-3':>10}")
    print("-" * 101)
    ozetler = {}
    for ad, lst in gruplar + [("TOPLAM BİRLEŞİK MASTER TEST", hepsi)]:
        oz = ozet_hesapla(lst)
        if not oz:
            continue
        ozetler[ad] = oz
        n = oz["n"]
        if ad.startswith("TOPLAM"):
            print("-" * 101)
        print(
            f"{ad:44}{n:>5}"
            f"{oz['sinif']/n:>11.1%} "
            f"{oz['t1']/n:>9.1%} "
            f"{oz['t3']/n:>9.1%} "
            f"{oz['a1']/n:>9.1%} "
            f"{oz['a3']/n:>9.1%}"
        )

    tot = ozetler.get("TOPLAM BİRLEŞİK MASTER TEST")
    if tot:
        fpr = (tot["fp"] / tot["n_safe"]) if tot["n_safe"] else 0.0
        tpr = (tot["tp"] / tot["n_vuln"]) if tot["n_vuln"] else 0.0
        say = Counter(r.get("durum", "") for r in hepsi)
        print(
            f"\n-> Özet ({tot['n']} örnek): "
            f"Güvenli/Zafiyet Ayrımı={tot['sinif']}/{tot['n']} ({tot['sinif']/tot['n']:.1%}) | "
            f"Aday/Bulgu Recall={tot['tp']}/{tot['n_vuln']} ({tpr:.1%}) | "
            f"Yanlış Alarm(FPR)={tot['fp']}/{tot['n_safe']} ({fpr:.1%}) | "
            f"Top-1={tot['t1']}/{tot['n']} ({tot['t1']/tot['n']:.1%}) | "
            f"Top-3={tot['t3']}/{tot['n']} ({tot['t3']/tot['n']:.1%}) | "
            f"Top-3 Aile={tot['a3']}/{tot['n']} ({tot['a3']/tot['n']:.1%})"
        )
        print(
            f"-> Güven kademesi dağılımı (n={len(hepsi)}): "
            f"AST bulgu={say['bulgu']}, aday_ajan={say['aday_ajan']}, "
            f"aday_yedek={say['aday_yedek']}, bulgu_yok={say['bulgu_yok']}, "
            f"kanit_yetersiz={say['kanit_yetersiz']}"
        )
    return ozetler


def calistir(llm_model=None, db_klasor="vulndb"):
    import agent
    from degerlendir_ajan import rapor_ozetle
    from rag_motoru import VulnRAG

    rag = VulnRAG(db_klasor=db_klasor, llm_model=llm_model or VARSAYILAN_LLM, emb_model=VARSAYILAN_EMB)

    # 1) 12 demo dosyasi
    ornek_sonuc = []
    print("\n--- [1/2] 12 Demo Dosyası (ornek_kodlar/, 11 dil) ---", flush=True)
    for yol, dil, beklenen, cwes in ORNEK_BEKLENEN:
        t0 = time.perf_counter()
        rapor, sonuc = agent.analiz_et(rag, dosya_adi=yol, max_tok=900)
        sure = round(time.perf_counter() - t0, 2)
        durum, cwe_aj = rapor_ozetle(rapor, sonuc)
        satir = {
            "id": os.path.basename(yol), "lang": dil, "beklenen": beklenen,
            "gercek": [kanonik_yap(c) for c in cwes], "durum": durum,
            "adimlar": sonuc["adimlar"], "cwe_ajan": cwe_aj, "sure_sn": sure,
            "hakem_calisti": bool(sonuc.get("hakem_calisti", False)),
            "hakem_sure_sn": float(sonuc.get("hakem_sure_sn", 0.0)),
        }
        ornek_sonuc.append(satir)
        p = satir_degerlendir(satir)
        print(f"  {yol:36} {dil:10} -> {durum:11} cwe={cwe_aj[:2]} t1={int(p['t1'])} a1={int(p['a1'])} ({sure}s)", flush=True)
    with open("sonuc_ornek_12.jsonl", "w", encoding="utf-8") as f:
        for r in ornek_sonuc:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")

    # 2) 32 11-dilli kor test
    kor32 = json.load(open("kor_test_32.json", encoding="utf-8"))
    kor_sonuc = []
    print(f"\n--- [2/2] {len(kor32)} Örnekli 11-Dilli Kör Test (kor_test_32.json) ---", flush=True)
    for i, o in enumerate(kor32, 1):
        t0 = time.perf_counter()
        rapor, sonuc = agent.analiz_et(rag, o["kod"], dil_ipucu=o["lang"], max_tok=900)
        sure = round(time.perf_counter() - t0, 2)
        durum, cwe_aj = rapor_ozetle(rapor, sonuc)
        satir = {
            "id": o["ad"], "lang": o["lang"], "beklenen": o["beklenen"],
            "gercek": [kanonik_yap(c) for c in o["cwes"]], "durum": durum,
            "adimlar": sonuc["adimlar"], "cwe_ajan": cwe_aj, "sure_sn": sure,
            "hakem_calisti": bool(sonuc.get("hakem_calisti", False)),
            "hakem_sure_sn": float(sonuc.get("hakem_sure_sn", 0.0)),
        }
        kor_sonuc.append(satir)
        p = satir_degerlendir(satir)
        print(f"  [{i:2}/{len(kor32)}] {o['ad']:7} {o['lang']:10} -> {durum:11} cwe={cwe_aj[:2]} ok={int(p['sinif'])} t1={int(p['t1'])} ({sure}s)", flush=True)
    with open("sonuc_kor_test_32.jsonl", "w", encoding="utf-8") as f:
        for r in kor_sonuc:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")

    print()
    return rapor_yazdir()


if __name__ == "__main__":
    komut = sys.argv[1] if len(sys.argv) > 1 else "rapor"
    if komut == "calistir":
        calistir()
    else:
        rapor_yazdir()
