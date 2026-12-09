"""Ara doğrulama kümesi (val_v3_clean, n=220) ve val80 sürüm karşılaştırması (FT-v1 / FT-v4 / FT-v5) betiği.

Kullanım:
  python dogrulama/val_dogrula.py          # val80 (FT-v1 / FT-v4 / FT-v5) sonuçlarını ve sızıntı durumunu raporlar
  python dogrulama/val_dogrula.py --rag    # Yerel Ollama ile val_v3_clean (n=220) üzerinde saf hibrit RAG ölçer
"""

import json
import os
import sys

KOKU = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if KOKU not in sys.path:
    sys.path.insert(0, KOKU)

from ortak import akraba_mi, kanonik_yap

sys.stdout.reconfigure(encoding="utf-8")

DOGRULAMA_DIZIN = os.path.dirname(os.path.abspath(__file__))
VAL_DOSYALARI = [
    ("FT-v1 (val80)", "val80_arbiter_v1_results.json"),
    ("FT-v4 (val80, Üretim)", "val80_kod-analiz-ft-v4_results.json"),
    ("FT-v5 (val80, Elendi)", "val80_kod-analiz-ft-v5_results.json"),
]


def _rrf4(kayit):
    skor = {}
    for anahtar, agirlik in (("rag3", 2.2), ("nr", 0.9), ("knn", 1.7), ("arb", 1.2)):
        for sira, ham in enumerate((kayit.get(anahtar) or [])[:3]):
            k = kanonik_yap(ham)
            skor[k] = skor.get(k, 0.0) + agirlik / (sira + 1)
    return [c for c, _ in sorted(skor.items(), key=lambda x: x[1], reverse=True)[:3]]


def val80_raporu():
    print("=== ARA DOĞRULAMA (val80, val_v3_clean alt kümesi, n=80) SÜRÜM KARŞILAŞTIRMASI ===")
    print("Not: test (n=76) ile 0 çakışma; vulndb/ ile 43/220 (Jaccard>=0.55) ve eğitimle 37/80 çakışma vardır.")
    print(f"{'Model Sürümü':24}{'RAG+LLM T1/T3':>16}{'NoRAG T1':>11}{'Hakem T1':>11}{'4-RRF T1/T3':>16}{'Aile-3':>9}")
    print("-" * 87)
    sonuclar = {}
    for ad, dosya in VAL_DOSYALARI:
        yol = os.path.join(DOGRULAMA_DIZIN, dosya)
        with open(yol, encoding="utf-8") as f:
            satirlar = json.load(f)
        n = len(satirlar)
        rag_t1 = sum(bool(r.get("rag3")) and kanonik_yap(r["rag3"][0]) in r["gt"] for r in satirlar)
        rag_t3 = sum(any(kanonik_yap(c) in r["gt"] for c in (r.get("rag3") or [])[:3]) for r in satirlar)
        nr_t1 = sum(bool(r.get("nr")) and kanonik_yap(r["nr"][0]) in r["gt"] for r in satirlar)
        arb_t1 = sum(bool(r.get("arb")) and kanonik_yap(r["arb"][0]) in r["gt"] for r in satirlar)
        rrf_t1 = rrf_t3 = rrf_a3 = 0
        for r in satirlar:
            top = _rrf4(r)
            gt = [kanonik_yap(g) for g in r["gt"]]
            if top and top[0] in gt:
                rrf_t1 += 1
            if any(c in gt for c in top):
                rrf_t3 += 1
            if any(akraba_mi(c, g) for c in top for g in gt):
                rrf_a3 += 1
        sonuclar[ad] = {"n": n, "rrf_t1": rrf_t1 / n, "rrf_t3": rrf_t3 / n, "a3": rrf_a3 / n}
        print(
            f"{ad:24}{f'{rag_t1/n:.1%} / {rag_t3/n:.1%}':>16}"
            f"{nr_t1/n:>11.1%}{arb_t1/n:>11.1%}"
            f"{f'{rrf_t1/n:.1%} / {rrf_t3/n:.1%}':>16}{rrf_a3/n:>9.1%}"
        )
    return sonuclar


def val_rag_olcum():
    from rag_motoru import VulnRAG

    val_yol = os.path.join(DOGRULAMA_DIZIN, "val_v3_clean.jsonl")
    with open(val_yol, encoding="utf-8") as f:
        satirlar = [json.loads(s) for s in f if s.strip()]
    rag = VulnRAG(db_klasor=os.path.join(KOKU, "vulndb"))
    t1 = t3 = a1 = a3 = 0
    for r in satirlar:
        gt = kanonik_yap(r["cwe"])
        knn = rag.ara(r["vuln"], dil=r["lang"], top_k=3)["knn_cwe"]
        if knn and knn[0] == gt:
            t1 += 1
        if gt in knn[:3]:
            t3 += 1
        if knn and akraba_mi(knn[0], gt):
            a1 += 1
        if any(akraba_mi(c, gt) for c in knn[:3]):
            a3 += 1
    n = len(satirlar)
    print(f"\n=== SAF HİBRİT RAG (vulndb/, n={n} val_v3_clean) ===")
    print(f"Top-1={t1}/{n} ({t1/n:.1%}) | Top-3={t3}/{n} ({t3/n:.1%}) | Aile-1={a1/n:.1%} | Aile-3={a3/n:.1%}")


if __name__ == "__main__":
    val80_raporu()
    if "--rag" in sys.argv[1:]:
        val_rag_olcum()
