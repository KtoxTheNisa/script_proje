import json
import os
import re
import sys
import time
from collections import Counter

import agent
from ortak import VARSAYILAN_EMB, VARSAYILAN_LLM, akraba_mi, kanonik_yap
from rag_motoru import VulnRAG

sys.stdout.reconfigure(encoding="utf-8")


def rapor_ozetle(rapor, sonuc=None):
    if isinstance(sonuc, dict) and sonuc.get("durum") in (
        "bulgu", "aday_ajan", "aday_yedek", "bulgu_yok", "kanit_yetersiz",
    ):
        cweler = [kanonik_yap(c) for c in (sonuc.get("cweler") or []) if c][:3]
        return sonuc["durum"], cweler

    ilk = (rapor or "").splitlines()[0] if rapor else ""
    if "Araçla doğrulanmış bulgu var" in ilk:
        durum = "bulgu"
    elif "İncelenmesi gereken açık adayı var" in ilk:
        durum = "aday_yedek" if "yedek" in rapor else "aday_ajan"
    elif "İncelenen kapsamda bulgu yok" in ilk:
        durum = "bulgu_yok"
    else:
        durum = "kanit_yetersiz"

    cweler = []
    for x in re.findall(r"\*\*CWE:\*\*\s*(CWE-\d+)", rapor or "", re.I):
        u = kanonik_yap(x)
        if u not in cweler:
            cweler.append(u)
    for blok in re.findall(r"\*\*Alternatif CWE'ler:\*\*\s*([^\n]+)", rapor or "", re.I):
        for x in re.findall(r"CWE-\d+", blok, re.I):
            u = kanonik_yap(x)
            if u not in cweler:
                cweler.append(u)
    return durum, cweler[:3]


def ozet_yazdir(satirlar):
    n = len(satirlar)
    if not n:
        return
    sayac = Counter(r["durum"] for r in satirlar)
    top1 = sum(bool(r["cwe_ajan"]) and kanonik_yap(r["cwe_ajan"][0]) in r["gercek"] for r in satirlar)
    top3 = sum(any(kanonik_yap(c) in r["gercek"] for c in r["cwe_ajan"][:3]) for r in satirlar)
    aile1 = sum(
        bool(r["cwe_ajan"]) and any(akraba_mi(r["cwe_ajan"][0], g) for g in r["gercek"])
        for r in satirlar
    )
    aile3 = sum(
        any(akraba_mi(c, g) for c in r["cwe_ajan"][:3] for g in r["gercek"])
        for r in satirlar
    )
    ort = sum(r.get("sure_sn", 0.0) for r in satirlar) / n
    print("\n=== AGENTIC AI DEĞERLENDİRME ÖZETİ ===")
    print(f"Kayıt sayısı     : {n} | Ortalama süre: {ort:.2f} sn/kod")
    print(f"Top-1 (23 CWE)   : {top1}/{n} ({top1 / n:.1%}) | Top-3: {top3}/{n} ({top3 / n:.1%})")
    print(f"Top-1 Aile       : {aile1}/{n} ({aile1 / n:.1%}) | Top-3 Aile: {aile3}/{n} ({aile3 / n:.1%})")
    print(
        f"Durum dağılımı   : bulgu={sayac['bulgu']}, aday_ajan={sayac['aday_ajan']}, "
        f"aday_yedek={sayac['aday_yedek']}, bulgu_yok={sayac['bulgu_yok']}, "
        f"kanit_yetersiz={sayac['kanit_yetersiz']}"
    )


def ana():
    split = sys.argv[1] if len(sys.argv) > 1 else "test"
    with open("veri_cokdilli.json", encoding="utf-8") as f:
        tum = json.load(f)
    kayitlar = [k for k in tum if k["split"] == split]

    limit = int(sys.argv[2]) if len(sys.argv) > 2 and sys.argv[2].isdigit() else None
    if limit is not None:
        kayitlar = kayitlar[:limit]
        cikti = f"sonuc_ajan_{split}_{limit}.jsonl"
    else:
        cikti = f"sonuc_ajan_{split}.jsonl"

    surum = 1
    gecerli_idler = {k["id"] for k in kayitlar}
    uyumlu = []
    if os.path.exists(cikti):
        with open(cikti, encoding="utf-8") as f:
            mevcut = [json.loads(s) for s in f if s.strip()]
        uyumlu = [r for r in mevcut if r.get("id") in gecerli_idler and r.get("v") == surum]
        if len(uyumlu) != len(mevcut):
            with open(cikti, "w", encoding="utf-8") as f:
                for r in uyumlu:
                    f.write(json.dumps(r, ensure_ascii=False) + "\n")
    bitenler = {r["id"] for r in uyumlu}

    if len(bitenler) < len(kayitlar):
        rag = VulnRAG(llm_model=VARSAYILAN_LLM, emb_model=VARSAYILAN_EMB)
        print(f"Ajan Değerlendirmesi Başladı: küme={split}, kayıt={len(kayitlar)}, LLM={VARSAYILAN_LLM}, Embed={VARSAYILAN_EMB}")
        for i, k in enumerate(kayitlar, 1):
            if k["id"] in bitenler:
                continue
            t0 = time.perf_counter()
            rapor, sonuc = agent.analiz_et(rag, k["vuln"], dil_ipucu=k["lang"], max_tok=900)
            sure = round(time.perf_counter() - t0, 2)
            durum, cwe_ajan = rapor_ozetle(rapor, sonuc)
            satir = {
                "v": surum,
                "id": k["id"],
                "kaynak": k.get("kaynak", "cvefixes"),
                "cve": k["cve"],
                "lang": k["lang"],
                "gercek": [kanonik_yap(w) for w in k["cwes"]],
                "durum": durum,
                "adimlar": sonuc["adimlar"],
                "cwe_ajan": cwe_ajan,
                "sure_sn": sure,
                "hakem_calisti": bool(sonuc.get("hakem_calisti", False)),
                "hakem_sure_sn": float(sonuc.get("hakem_sure_sn", 0.0)),
            }
            with open(cikti, "a", encoding="utf-8") as f:
                f.write(json.dumps(satir, ensure_ascii=False) + "\n")
            uyumlu.append(satir)
            print(
                f"[{i}/{len(kayitlar)}] {k['lang']:10} {k['cve']:16} gercek={satir['gercek']} "
                f"| durum={durum:14} | ajan={cwe_ajan[:2]} | {sure:.2f}s",
                flush=True,
            )

    ozet_yazdir(uyumlu)


if __name__ == "__main__":
    ana()
