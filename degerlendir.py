import json
import os
import re
import sys

from ortak import VARSAYILAN_EMB, VARSAYILAN_LLM, kanonik_yap
from rag_motoru import VulnRAG

sys.stdout.reconfigure(encoding="utf-8")

def cwe_ayikla(metin):
    if re.search(r"\*\*Status\*\*\s*:\s*`?Safe\b", metin or "", re.I):
        return []
    bulunan = []
    m = re.search(r"\*\*CWE\*\*([\s\S]*?)(?:\*\*Fixed|\Z)", metin or "", re.I)
    kaynak = m.group(1) if m else (metin or "")
    for x in re.findall(r"CWE-\d+", kaynak, re.I):
        u = x.upper()
        if u not in bulunan:
            bulunan.append(u)
    return bulunan[:3]


def ana():
    split = sys.argv[1] if len(sys.argv) > 1 else "test"
    with open("veri_cokdilli.json", encoding="utf-8") as f:
        tum = json.load(f)
    kayitlar = [k for k in tum if k["split"] == split]

    if len(sys.argv) > 2 and sys.argv[2].isdigit():
        kayitlar = kayitlar[:int(sys.argv[2])]

    cikti = f"sonuc_{split}.jsonl"
    surum = 5
    rag = VulnRAG(llm_model=VARSAYILAN_LLM, emb_model=VARSAYILAN_EMB)

    gecerli_idler = {k["id"] for k in kayitlar}
    bitenler = set()
    if os.path.exists(cikti):
        with open(cikti, encoding="utf-8") as f:
            mevcut = [json.loads(s) for s in f if s.strip()]
        uyumlu = [r for r in mevcut if r.get("id") in gecerli_idler and r.get("v") == surum]
        if len(uyumlu) != len(mevcut):
            with open(cikti, "w", encoding="utf-8") as f:
                for r in uyumlu:
                    f.write(json.dumps(r, ensure_ascii=False) + "\n")
        bitenler = {r["id"] for r in uyumlu}

    print(f"Değerlendirme Başladı: küme={split}, kayıt={len(kayitlar)}, LLM={VARSAYILAN_LLM}, Embed={VARSAYILAN_EMB}")

    for i, k in enumerate(kayitlar, 1):
        if k["id"] in bitenler:
            continue

        rag_metin, arama = rag.analiz_et(k["vuln"], dosya_adi=k["filename"], max_tok=200)
        cwe_rag_llm = cwe_ayikla(rag_metin)

        norag_metin = rag.analiz_et_ragsiz(k["vuln"], dosya_adi=k["filename"], max_tok=200)
        cwe_norag = cwe_ayikla(norag_metin)

        satir = {
            "v": surum,
            "id": k["id"],
            "kaynak": k.get("kaynak", "cvefixes"),
            "cve": k["cve"],
            "lang": k["lang"],
            "gercek": [kanonik_yap(w) for w in k["cwes"]],
            "cwe_knn": arama["knn_cwe"],
            "cwe_norag": cwe_norag,
            "cwe_rag_llm": cwe_rag_llm,
        }
        with open(cikti, "a", encoding="utf-8") as f:
            f.write(json.dumps(satir, ensure_ascii=False) + "\n")

        print(
            f"[{i}/{len(kayitlar)}] {k['lang']:10} {k['cve']:16} gercek={satir['gercek']} "
            f"| rag_npdot={arama['knn_cwe'][:2]} | sadece_llm={cwe_norag[:2]} | rag+llm={cwe_rag_llm[:2]}",
            flush=True,
        )


if __name__ == "__main__":
    ana()
