import json
import os
import sys
from collections import Counter

from ortak import CWE_AILE, akraba_mi, kanonik_yap

sys.stdout.reconfigure(encoding="utf-8")

split = sys.argv[1] if len(sys.argv) > 1 else "test"
sinif_say = len(CWE_AILE)

with open("veri_cokdilli.json", encoding="utf-8") as f:
    tum = json.load(f)
kb = [k for k in tum if k["split"] == "kb"]
train = [k for k in tum if k["split"] == "train"]
sik_3 = [c for c, _ in Counter(cw for k in kb for cw in k["cwes"]).most_common(3)]

with open(f"sonuc_{split}.jsonl", encoding="utf-8") as f:
    satirlar = [json.loads(s) for s in f if s.strip()]

ajan_harita = {}
ajan_yol = f"sonuc_ajan_{split}.jsonl"
if os.path.exists(ajan_yol):
    with open(ajan_yol, encoding="utf-8") as f:
        ajan_harita = {r["id"]: r for r in (json.loads(s) for s in f if s.strip())}


def eslesme(tahmin, r, k, mod):
    kan_g = r["gercek"]
    for t in tahmin[:k]:
        if mod == "kanonik" and kanonik_yap(t) in kan_g:
            return True
        if mod == "aile" and any(akraba_mi(t, g) for g in kan_g):
            return True
    return False


def tablo_yazdir(alt_satirlar, baslik):
    m = len(alt_satirlar)
    if not m:
        return
    print(f"\n=== {baslik} (n={m}) ===")
    print(
        f"{'Yöntem':36}"
        f"{f'Top-1 ({sinif_say} CWE)':>16}{f'Top-3 ({sinif_say} CWE)':>16}"
        f"{'Top-1 Aile':>14}{'Top-3 Aile':>14}"
    )
    print("-" * 96)
    yontemler = [
        ("1. En sık 3 CWE (Taban)", None),
        ("2. Sadece LLM (RAG yok)", "cwe_norag"),
        ("3. Sadece RAG (np.dot, LLM yok)", "cwe_knn"),
        ("4. Tek-Turlu RAG + LLM", "cwe_rag_llm"),
    ]
    for ad, anahtar in yontemler:
        tahminler = [sik_3 if anahtar is None else r[anahtar] for r in alt_satirlar]
        oranlar = [
            sum(eslesme(t, r, k, mod) for t, r in zip(tahminler, alt_satirlar)) / m
            for mod in ("kanonik", "aile")
            for k in (1, 3)
        ]
        print(
            f"{ad:36}"
            f"{oranlar[0]:>16.1%}{oranlar[1]:>16.1%}"
            f"{oranlar[2]:>14.1%}{oranlar[3]:>14.1%}"
        )

    if ajan_harita and all(r["id"] in ajan_harita for r in alt_satirlar):
        ajan_kayitlar = [ajan_harita[r["id"]] for r in alt_satirlar]
        oranlar = [
            sum(eslesme(a["cwe_ajan"], r, k, mod) for a, r in zip(ajan_kayitlar, alt_satirlar)) / m
            for mod in ("kanonik", "aile")
            for k in (1, 3)
        ]
        print(
            f"{'5. Agentic AI + RAG (Teslim)':36}"
            f"{oranlar[0]:>16.1%}{oranlar[1]:>16.1%}"
            f"{oranlar[2]:>14.1%}{oranlar[3]:>14.1%}"
        )
        say = Counter(a["durum"] for a in ajan_kayitlar)
        ort = sum(a.get("sure_sn", 0.0) for a in ajan_kayitlar) / m
        print(
            f"   -> Ajan özeti: bulgu={say['bulgu']}, aday_ajan={say['aday_ajan']}, "
            f"aday_yedek={say['aday_yedek']}, bulgu_yok={say['bulgu_yok']}, "
            f"kanit_yetersiz={say['kanit_yetersiz']} | ort={ort:.2f} sn/kod"
        )


kb_vektor_say = len(kb)
if os.path.exists(os.path.join("vulndb", "kayitlar.json")):
    try:
        kb_vektor_say = len(json.load(open(os.path.join("vulndb", "kayitlar.json"), encoding="utf-8")).get("documents") or [])
    except Exception:
        pass
print(f"Veri Özeti: aktif_vulndb={kb_vektor_say}, çekirdek_kb={len(kb)}, train={len(train)} | Test ({split}): n={len(satirlar)}")
tablo_yazdir(satirlar, f"GENEL CWE TESPİT SONUÇLARI - {split.upper()}")

betik_ve_web = [r for r in satirlar if r["lang"] not in ("C", "C++")]
tablo_yazdir(betik_ve_web, "Betik, Web & Uygulama Dilleri (Python / PHP / JS / Ruby / Java / Go / C#)")
