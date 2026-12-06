import json
import sys

from agent import analiz_et, iz_ozeti
from ortak import VARSAYILAN_EMB, VARSAYILAN_LLM
from rag_motoru import VulnRAG

sys.stdout.reconfigure(encoding="utf-8")


def dosya_analiz(rag, yol):
    metin, sonuc = analiz_et(rag, dosya_adi=yol)
    print(f"=== DOSYA ANALİZİ: {yol} (Dil: {sonuc['dil']}) ===")
    print(f"Araç sırası: {iz_ozeti(sonuc)}")
    if sonuc["ornekler"]:
        print("Vektör DB eşleşmeleri (np.dot):")
    for o in sonuc["ornekler"]:
        print(f"  -> {o['cve']} ({o['lang']}) | {o['cwe_names']} | np.dot={o['skor']:.3f}")
    print("\n--- Model Yanıtı ---")
    print(metin)


def test_vitrin(rag, adet=5):
    with open("veri_cokdilli.json", encoding="utf-8") as f:
        tum = json.load(f)
    test = [k for k in tum if k["split"] == "test"][:adet]
    for sira, k in enumerate(test, 1):
        metin, sonuc = analiz_et(rag, k["vuln"], dil_ipucu=k["lang"], max_tok=700)
        print("=" * 70)
        print(f"[{sira}/{len(test)}] Dil: {k['lang']} | {k['cve']} | Gerçek: {k['cwes']}")
        print(f"Araç sırası: {iz_ozeti(sonuc)}")
        for o in sonuc["ornekler"]:
            print(f"  -> {o['cve']} ({o['lang']}) | {o['cwe_names']} | np.dot={o['skor']:.3f}")
        print("\nModel Yanıtı:\n" + metin + "\n")


if __name__ == "__main__":
    rag = VulnRAG(llm_model=VARSAYILAN_LLM, emb_model=VARSAYILAN_EMB)
    if len(sys.argv) > 1 and not sys.argv[1].isdigit():
        dosya_analiz(rag, sys.argv[1])
    else:
        n = int(sys.argv[1]) if len(sys.argv) > 1 and sys.argv[1].isdigit() else 5
        test_vitrin(rag, n)
