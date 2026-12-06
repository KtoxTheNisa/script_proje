import json
import os
import shutil
from collections import defaultdict

CIKTI_KLASOR = "openwebui_kb"


def ana():
    if os.path.exists(CIKTI_KLASOR):
        shutil.rmtree(CIKTI_KLASOR)
    os.makedirs(CIKTI_KLASOR, exist_ok=True)
    with open("veri_cokdilli.json", encoding="utf-8") as f:
        tum = json.load(f)
    kb = [k for k in tum if k["split"] == "kb"]

    gruplar = defaultdict(list)
    for k in kb:
        gruplar[k["aile"]].append(k)

    # Open WebUI parçalama (chunking) yaptığında CWE etiketi ile kodun birbirinden kopmaması için
    # her kaydın başlığını doğrudan kod bloğunun ilk satırında da tutuyoruz.
    for aile, kayitlar in sorted(gruplar.items()):
        yol = os.path.join(CIKTI_KLASOR, f"rag_{aile}.md")
        with open(yol, "w", encoding="utf-8") as f:
            f.write(f"# Security Vulnerability & Patch Reference: {aile}\n\n")
            for k in kayitlar:
                etiket = f"[{k['cve']} | Language: {k['lang']} | {k['cwe_names']}]"
                f.write(f"### {etiket}\n")
                f.write(f"```{k['lang'].lower()}\n// {etiket} - VULNERABLE PATTERN\n{k['vuln'][:950]}\n```\n")
                if k.get("fixed"):
                    f.write(f"```{k['lang'].lower()}\n// {etiket} - PATCHED SAFE PATTERN\n{k['fixed'][:550]}\n```\n")
                elif k.get("diff"):
                    f.write(f"```diff\n# {etiket} - SECURITY FIX DIFF\n{k['diff'][:400]}\n```\n")
                f.write("\n---\n\n")

    print(f"{CIKTI_KLASOR}/ klasörüne {len(gruplar)} kategori dosyası ({len(kb)} öz-kapsamlı RAG örneği) aktarıldı.")


if __name__ == "__main__":
    ana()
