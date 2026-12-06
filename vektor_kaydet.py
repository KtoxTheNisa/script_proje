import json
import os
import shutil

import chromadb
import numpy as np

from ortak import DB_KLASOR, VARSAYILAN_EMB, embedding_metni_olustur, ollama_secenekleri, yerel_ollama


def normalize_et(matris):
    m = np.array(matris, dtype=np.float32)
    norm = np.linalg.norm(m, axis=-1, keepdims=True)
    norm[norm == 0] = 1.0
    return m / norm


def ana():
    with open("veri_cokdilli.json", encoding="utf-8") as f:
        tum = json.load(f)
    kb = [k for k in tum if k["split"] == "kb"]

    if os.path.exists(DB_KLASOR):
        shutil.rmtree(DB_KLASOR)
    os.makedirs(DB_KLASOR, exist_ok=True)

    from chromadb.config import Settings
    istemci = chromadb.PersistentClient(path=DB_KLASOR, settings=Settings(anonymized_telemetry=False))
    koleksiyon = istemci.create_collection("kod_kb")

    print(f"RAG örnekleri embed edilip kaydediliyor ({len(kb)} örnek, model={VARSAYILAN_EMB})...")

    tum_vektorler = []
    tum_belgeler = []
    tum_meta = []

    adim = 48
    for i in range(0, len(kb), adim):
        paket = kb[i:i + adim]
        metinler = [embedding_metni_olustur(k["vuln"], k["lang"]) for k in paket]
        vektorler = normalize_et(
            yerel_ollama().embed(model=VARSAYILAN_EMB, input=metinler, options=ollama_secenekleri())["embeddings"]
        )

        meta = [{
            "cve": k["cve"],
            "kaynak": k.get("kaynak", "cvefixes"),
            "lang": k["lang"],
            "cwes": ",".join(k["cwes"]),
            "cwe_names": k["cwe_names"][:260],
            "diff": (k.get("diff") or "")[:600],
            "fixed": (k.get("fixed") or "")[:1000],
        } for k in paket]
        belgeler = [k["vuln"][:2000] for k in paket]

        koleksiyon.add(
            ids=[k["id"] for k in paket],
            documents=belgeler,
            embeddings=vektorler.tolist(),
            metadatas=meta,
        )
        tum_vektorler.append(vektorler)
        tum_belgeler.extend(belgeler)
        tum_meta.extend(meta)
        print(f"  {min(i + adim, len(kb))}/{len(kb)} örnek kaydedildi", flush=True)

    # Farklı Python/ChromaDB sürümlerinde kesintisiz çalışması için taşınabilir NumPy + JSON yedeği
    np.savez_compressed(os.path.join(DB_KLASOR, "vektorler.npz"), embeddings=np.vstack(tum_vektorler))
    with open(os.path.join(DB_KLASOR, "kayitlar.json"), "w", encoding="utf-8") as f:
        json.dump({"documents": tum_belgeler, "metadatas": tum_meta}, f, ensure_ascii=False)

    print(f"Tamamlandı! vulndb içinde {koleksiyon.count()} vektör (ChromaDB + taşınabilir .npz yedeği) hazır.")


if __name__ == "__main__":
    ana()
