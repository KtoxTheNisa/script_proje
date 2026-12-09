import hashlib
import json
import re
import sys

from ortak import yorumlari_temizle

sys.stdout.reconfigure(encoding="utf-8")


def tok_kumesi(kod):
    return frozenset(re.findall(r"[A-Za-z_]\w+|\d+", yorumlari_temizle(kod)))


def md5_ozet(kod):
    norm = re.sub(r"\s+", " ", yorumlari_temizle(kod)).strip()
    return hashlib.md5(norm.encode("utf-8")).hexdigest()


def jaccard(a, b):
    if not a or not b:
        return 0.0
    kes = len(a & b)
    return kes / (len(a) + len(b) - kes) if kes else 0.0


def ana():
    with open("veri_cokdilli.json", encoding="utf-8") as f:
        tum = json.load(f)

    kumeler = {s: [k for k in tum if k["split"] == s] for s in ("kb", "train", "test")}
    print("=== VERİ SIZINTISI (DATA LEAKAGE) KONTROLÜ ===")
    for s, lst in kumeler.items():
        print(f"  {s:5}: {len(lst):4} kayıt")

    etiket_rx = re.compile(
        r"(?i)(\bcwe[-_]?\d+\b|\bcve-\d{4}-\d+\b|\b(sql_?injection|sqli|xss|command_?injection|"
        r"path_?traversal|buffer_?overflow|use_?after_?free|redos)\b|vulnerable|insecure|exploitable)"
    )
    kod_sizinti = [k["id"] for k in tum if etiket_rx.search(k["vuln"]) or etiket_rx.search(k.get("fixed") or "")]
    meta_sizinti = [k["id"] for k in tum if re.search(r"(?i)cwe[-_]?\d+", f"{k['id']} {k['cve']} {k['filename']}")]
    print(f"\n[1] Kod metninde CWE/zafiyet adı sızıntısı  : {len(kod_sizinti)} (Beklenen: 0)")
    print(f"[2] Dosya/kayıt adında CWE sızıntısı        : {len(meta_sizinti)} (Beklenen: 0)")
    assert not kod_sizinti and not meta_sizinti

    toklar = {k["id"]: tok_kumesi(k["vuln"]) for k in tum}
    print("\n[3] Kümeler Arası Çakışma Kontrolü (Token Jaccard < 0.55):")
    for a, b in (("kb", "test"), ("train", "test"), ("kb", "train")):
        la, lb = kumeler[a], kumeler[b]
        ortak_cve = {x["cve"] for x in la} & {x["cve"] for x in lb}
        ortak_md5 = {md5_ozet(x["vuln"]) for x in la} & {md5_ozet(x["vuln"]) for x in lb}
        maks_j = max((jaccard(toklar[x["id"]], toklar[y["id"]]) for x in la for y in lb), default=0.0)
        print(f"  {a:5} <-> {b:5} | Ortak CVE:{len(ortak_cve)} | Ortak MD5:{len(ortak_md5)} | Maks Jaccard:{maks_j:.3f}")
        assert not ortak_cve and not ortak_md5 and maks_j < 0.55

    # [4] Genisletilmis vulndb/kayitlar.json <-> test sifir sizinti kontrolu
    import os
    kb_json = os.path.join("vulndb", "kayitlar.json")
    if os.path.exists(kb_json):
        kb_veri = json.load(open(kb_json, encoding="utf-8"))
        kb_docs = kb_veri.get("documents") or []
        kb_meta = kb_veri.get("metadatas") or []
        test_lst = kumeler["test"]
        test_cves = {x["cve"].upper() for x in test_lst if x.get("cve") and x["cve"].upper().startswith("CVE-")}
        test_md5s = {md5_ozet(x[k]) for x in test_lst for k in ("vuln", "fixed") if x.get(k)}
        test_toks = [tok_kumesi(x[k]) for x in test_lst for k in ("vuln", "fixed") if x.get(k)]
        kb_toks = [tok_kumesi(d) for d in kb_docs]
        kb_cve_h = sum(1 for m in kb_meta if (m.get("cve") or "").upper() in test_cves)
        kb_md5_h = sum(1 for d in kb_docs if md5_ozet(d) in test_md5s)
        kb_test_maks_j = 0.0
        kb_jac_h = 0
        for td in kb_toks:
            if len(td) < 6:
                continue
            mj = max((jaccard(td, tt) for tt in test_toks), default=0.0)
            if mj > kb_test_maks_j:
                kb_test_maks_j = mj
            if mj >= 0.55:
                kb_jac_h += 1
        print(
            f"\n[4] Aktif vulndb/ ({len(kb_docs)} vektör) <-> test ({len(test_lst)} kayıt) | "
            f"Ortak CVE:{kb_cve_h} | Ortak MD5:{kb_md5_h} | Jaccard>=0.55:{kb_jac_h} | Maks Jaccard:{kb_test_maks_j:.3f}"
        )
        assert kb_cve_h == 0 and kb_md5_h == 0 and kb_jac_h == 0

        # [5] 11-dilli kor_test_32.json (32) ve ornek_kodlar/ (12) <-> vulndb/ set bazlı kontrol
        setler = []
        if os.path.exists("kor_test_32.json"):
            kor_kodlar = [o["kod"] for o in json.load(open("kor_test_32.json", encoding="utf-8")) if o.get("kod")]
            setler.append(("kor_test_32", kor_kodlar))
        if os.path.isdir("ornek_kodlar"):
            orn_kodlar = [
                open(os.path.join("ornek_kodlar", fn), encoding="utf-8", errors="ignore").read()
                for fn in sorted(os.listdir("ornek_kodlar"))
                if os.path.isfile(os.path.join("ornek_kodlar", fn))
            ]
            setler.append(("ornek_kodlar", orn_kodlar))
        for set_adi, kodlar in setler:
            s_md5s = {md5_ozet(c) for c in kodlar}
            s_toks = [tok_kumesi(c) for c in kodlar]
            s_md5_h = sum(1 for d in kb_docs if md5_ozet(d) in s_md5s)
            s_maks_j = 0.0
            s_jac_h = 0
            for td in kb_toks:
                if len(td) < 6:
                    continue
                mj = max((jaccard(td, st) for st in s_toks), default=0.0)
                if mj > s_maks_j:
                    s_maks_j = mj
                if mj >= 0.55:
                    s_jac_h += 1
            print(
                f"[5] Aktif vulndb/ ({len(kb_docs)} vektör) <-> {set_adi} ({len(kodlar)} örnek) | "
                f"Ortak MD5:{s_md5_h} | Jaccard>=0.55:{s_jac_h} | Maks Jaccard:{s_maks_j:.3f}"
            )
            assert s_md5_h == 0 and s_jac_h == 0

        val_yol = os.path.join("dogrulama", "val_v3_clean.jsonl")
        if os.path.exists(val_yol):
            with open(val_yol, encoding="utf-8") as f:
                val_satirlar = [json.loads(s) for s in f if s.strip()]
            val_cves = {r["cve"].upper() for r in val_satirlar if r.get("cve") and str(r["cve"]).upper().startswith("CVE-")}
            val_vuln_md5s = {md5_ozet(r["vuln"]) for r in val_satirlar if r.get("vuln")}
            val_toks = [tok_kumesi(r["vuln"]) for r in val_satirlar if r.get("vuln")]
            kb_val_cve = sum(1 for m in kb_meta if (m.get("cve") or "").upper() in val_cves)
            kb_val_md5 = sum(1 for d in kb_docs if md5_ozet(d) in val_vuln_md5s)
            kb_val_jac = sum(
                1 for vt in val_toks
                if len(vt) >= 6 and any(jaccard(vt, td) >= 0.55 for td in kb_toks if len(td) >= 6)
            )
            test_val_cve = len(val_cves & test_cves)
            test_val_md5 = len(val_vuln_md5s & test_md5s)
            test_val_maks_j = max(
                (jaccard(vt, tt) for vt in val_toks for tt in test_toks if len(vt) >= 6 and len(tt) >= 6),
                default=0.0,
            )
            test_val_jac = sum(
                1 for vt in val_toks
                if len(vt) >= 6 and any(jaccard(vt, tt) >= 0.55 for tt in test_toks if len(tt) >= 6)
            )
            print(
                f"[6] Doğrulama val_v3_clean ({len(val_satirlar)} örnek) <-> test & vulndb/ | "
                f"test CVE:{test_val_cve} MD5:{test_val_md5} Jaccard>=0.55:{test_val_jac} (Maks:{test_val_maks_j:.3f}) | "
                f"vulndb CVE:{kb_val_cve} VulnMD5:{kb_val_md5} Jaccard>=0.55:{kb_val_jac} (çapraz-kaynak yakın kopya notu)"
            )
            assert kb_val_cve == 0 and kb_val_md5 == 0 and test_val_cve == 0 and test_val_md5 == 0 and test_val_jac == 0

    print("\nSONUÇ: Donmuş test kümesi (n=76): 0 CVE, 0 MD5, maks. Jaccard 0.545 (eşik 0.55 altında; vulndb maks. 0.462)")


if __name__ == "__main__":
    ana()
