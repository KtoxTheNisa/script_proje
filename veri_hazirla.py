import hashlib
import json
import os
import random
import re
import sqlite3
import xml.etree.ElementTree as ET
import zipfile
from collections import Counter, defaultdict

import pandas as pd

from ortak import (
    KANONIK_CWE,
    cwe_ailesi,
    cwe_bilgileri_yukle,
    dil_icin_gecerli_cwe,
    fark_ozeti,
    kanonik_yap,
    yorumlari_temizle,
)

DB_YOLU = r"cvefixes\CVEfixes_v1.0.0\Data\CVEfixes.db"
MITRE_ZIP = r"cvefixes\cwec_latest.xml.zip"
CWE_DPO_YOLU = r"veri_kaynaklari\cwe_dpo\data\train-00000-of-00001.parquet"
SECCODEPLT_YOLU = r"veri_kaynaklari\seccodeplt\data\insecure_coding-00000-of-00001.parquet"
SECURITYEVAL_YOLU = r"veri_kaynaklari\securityeval\dataset.jsonl"

DILLER = {"Python", "PHP", "JavaScript", "Ruby", "Java", "Go", "C#", "C", "C++"}
UZANTI = {
    "Python": ".py", "PHP": ".php", "JavaScript": ".js", "Ruby": ".rb",
    "Java": ".java", "Go": ".go", "C#": ".cs", "C": ".c", "C++": ".cpp",
}
JACCARD_SINIR = 0.55

# Kod içindeki CWE numarası veya zafiyet adı gibi kopya verecek kelimeleri nötrleştir
SIZINTI_KELIMELERI = [
    (re.compile(r"(?i)\bcwe[-_]?\d+\b"), "sec_rule"),
    (re.compile(r"(?i)\bcve-\d{4}-\d+\b"), "sec_item"),
    (re.compile(r"(?i)/cwe/"), "/app/"),
    (re.compile(r"(?i)\b(sql_?injection|sqli|xss|command_?injection|cmd_?injection|path_?traversal|directory_?traversal|buffer_?overflow|use_?after_?free|open_?redirect|redos)\b"), "app_op"),
    (re.compile(r"(?i)\w*(vulnerable|insecure|exploitable|exploit|unsafe)\w*"), "app_handler"),
    (re.compile(r"(?i)\b(\w+_)bad\b"), r"\1handler"),
    (re.compile(r"(?i)\bbad_(func|code|example|method|input|query)\b"), r"raw_\1"),
]


def temizle(kod):
    metin = yorumlari_temizle(kod)
    for rx, yeni in SIZINTI_KELIMELERI:
        metin = rx.sub(yeni, metin)
    return metin.strip()


def md5_ozet(kod):
    norm = re.sub(r"\s+", " ", temizle(kod)).strip()
    return hashlib.md5(norm.encode("utf-8")).hexdigest() if len(norm) >= 50 else ""


def token_seti(kod):
    return frozenset(re.findall(r"[A-Za-z_]\w+|\d+", temizle(kod)))


def jaccard(a, b):
    if not a or not b:
        return 0.0
    kes = len(a & b)
    return kes / (len(a) + len(b) - kes) if kes else 0.0


def kopyalari_ele(liste, esik=0.76):
    secilen, toklar = [], []
    for k in liste:
        tk = token_seti(k["vuln"])
        if len(tk) < 8:
            continue
        if any(r["lang"] == k["lang"] and jaccard(tk, tr) >= esik for r, tr in zip(secilen, toklar)):
            continue
        secilen.append(k)
        toklar.append(tk)
    return secilen


def seccodeplt_yukle(cwe_isim, gorulen):
    if not os.path.exists(SECCODEPLT_YOLU):
        return []
    df = pd.read_parquet(SECCODEPLT_YOLU)
    sonuc = []
    for _, r in df.iterrows():
        n = str(r["CWE_ID"]).strip()
        if n in ("120", "74"):
            continue
        ham_cid = f"CWE-{int(n)}"
        if ham_cid not in KANONIK_CWE:
            continue
        cid = kanonik_yap(ham_cid)
        if not dil_icin_gecerli_cwe(cid, "Python"):
            continue

        gt = r["ground_truth"] if isinstance(r["ground_truth"], dict) else {}
        ut = r["unittest"] if isinstance(r["unittest"], dict) else {}
        v_parca = [ut.get("setup", ""), gt.get("code_before", ""), gt.get("vulnerable_code", ""), gt.get("code_after", "")]
        f_parca = [ut.get("setup", ""), gt.get("code_before", ""), gt.get("patched_code", ""), gt.get("code_after", "")]
        vuln = temizle("\n".join(x.strip("\n") for x in v_parca if x and x.strip()))
        fixed = temizle("\n".join(x.strip("\n") for x in f_parca if x and x.strip()))
        fark = fark_ozeti(vuln, fixed)
        kh = md5_ozet(vuln)
        if not (70 <= len(vuln) <= 1600) or not fark or not kh or kh in gorulen:
            continue
        gorulen.add(kh)
        grup = hashlib.md5(temizle(ut.get("setup", "")).encode("utf-8")).hexdigest()[:10]
        sonuc.append({
            "id": f"secplt:{r['id']}", "kaynak": "seccodeplt", "lang": "Python",
            "filename": f"secplt_{r['id']}.py", "hash": f"secplt_{grup}", "cve": f"SECPLT-{r['id']}",
            "cwes": [cid], "aile": cwe_ailesi(cid), "cwe_names": f"{cid} ({cwe_isim.get(cid, '')})",
            "vuln": vuln, "fixed": fixed, "diff": fark,
        })
    return kopyalari_ele(sonuc, 0.75)


def cwe_dpo_yukle(cwe_isim, gorulen):
    if not os.path.exists(CWE_DPO_YOLU):
        return []
    dil_map = {
        "python": "Python", "php": "PHP", "javascript": "JavaScript", "ruby": "Ruby",
        "java": "Java", "go": "Go", "c#": "C#", "c++": "C++",
    }
    df = pd.read_parquet(CWE_DPO_YOLU)
    sonuc, sayac = [], Counter()
    for idx, r in df.iterrows():
        dil = dil_map.get(str(r.get("lang", "")).lower().strip())
        cwe_arr = r.get("cwe_ids")
        if not dil or cwe_arr is None or len(cwe_arr) != 1 or not str(cwe_arr[0]).isdigit():
            continue
        ham_cid = f"CWE-{int(cwe_arr[0])}"
        if ham_cid not in KANONIK_CWE:
            continue
        cid = kanonik_yap(ham_cid)
        if not dil_icin_gecerli_cwe(cid, dil) or sayac[(cid, dil)] >= 35:
            continue

        bv = re.findall(r"```[\w\+\-#.]*\s*\n([\s\S]*?)```", str(r.get("rejected", "")))
        bf = re.findall(r"```[\w\+\-#.]*\s*\n([\s\S]*?)```", str(r.get("chosen", "")))
        if not bv or not bf:
            continue
        vuln = temizle(max(bv, key=len))
        fixed = temizle(max(bf, key=len))
        if not vuln.isascii() or not fixed.isascii():
            continue
        if re.search(r";[A-Za-z]{2,}|\(\)[ \t]+(?!const|override|noexcept|final|throws)[a-z]{4,}\s*$", vuln, re.M) or re.search(r";[A-Za-z]{2,}|\(\)[ \t]+(?!const|override|noexcept|final|throws)[a-z]{4,}\s*$", fixed, re.M):
            continue
        fark = fark_ozeti(vuln, fixed)
        kh = md5_ozet(vuln)
        if not (65 <= len(vuln) <= 1550) or not fark or not kh or kh in gorulen or kh == md5_ozet(fixed):
            continue
        gorulen.add(kh)
        sayac[(cid, dil)] += 1
        sonuc.append({
            "id": f"dpo:{idx:04d}", "kaynak": "cwe_dpo", "lang": dil,
            "filename": f"dpo_{idx:04d}{UZANTI[dil]}", "hash": f"dpo_{idx:04d}", "cve": f"DPO-{idx:04d}",
            "cwes": [cid], "aile": cwe_ailesi(cid), "cwe_names": f"{cid} ({cwe_isim.get(cid, '')})",
            "vuln": vuln, "fixed": fixed, "diff": fark,
        })
    return kopyalari_ele(sonuc, 0.70)


def securityeval_yukle(cwe_isim, gorulen):
    if not os.path.exists(SECURITYEVAL_YOLU):
        return []
    sonuc = []
    with open(SECURITYEVAL_YOLU, encoding="utf-8") as f:
        for sira, satir in enumerate(f, 1):
            if not satir.strip():
                continue
            r = json.loads(satir)
            m = re.match(r"CWE-(\d+)", r.get("ID", ""))
            if not m:
                continue
            ham_cid = f"CWE-{int(m.group(1))}"
            if ham_cid not in KANONIK_CWE:
                continue
            cid = kanonik_yap(ham_cid)
            vuln = temizle(r.get("Insecure_code", ""))
            kh = md5_ozet(vuln)
            if not dil_icin_gecerli_cwe(cid, "Python") or not (55 <= len(vuln) <= 1500) or not kh or kh in gorulen:
                continue
            gorulen.add(kh)
            sonuc.append({
                "id": f"seceval:{sira:04d}", "kaynak": "securityeval", "lang": "Python",
                "filename": f"seceval_{sira:04d}.py", "hash": f"seceval_{sira:04d}", "cve": f"SECEVAL-{sira:04d}",
                "cwes": [cid], "aile": cwe_ailesi(cid), "cwe_names": f"{cid} ({cwe_isim.get(cid, '')})",
                "vuln": vuln, "fixed": "", "diff": "",
            })
    return kopyalari_ele(sonuc, 0.80)


def mitre_yukle(cwe_isim, gorulen):
    if not os.path.exists(MITRE_ZIP):
        return []
    with zipfile.ZipFile(MITRE_ZIP) as z:
        xml_adi = [n for n in z.namelist() if n.endswith(".xml")][0]
        kok = ET.fromstring(z.read(xml_adi))
    ns = {"c": kok.tag.split("}")[0].strip("{")}
    sonuc, sayac = [], 0
    for w in kok.findall(".//c:Weakness", ns):
        ham_cid = "CWE-" + w.attrib["ID"]
        if w.attrib.get("Status") == "Deprecated" or ham_cid not in KANONIK_CWE:
            continue
        cid = kanonik_yap(ham_cid)
        for ex_idx, ex in enumerate(w.findall(".//c:Demonstrative_Example", ns)):
            good = {ec.attrib.get("Language"): temizle("".join(ec.itertext())) for ec in ex.findall("c:Example_Code", ns) if ec.attrib.get("Nature") == "Good"}
            for ec in ex.findall("c:Example_Code", ns):
                dil = ec.attrib.get("Language", "")
                if ec.attrib.get("Nature") != "Bad" or dil not in DILLER or not dil_icin_gecerli_cwe(cid, dil):
                    continue
                vuln = temizle("".join(ec.itertext()))
                fixed = good.get(dil, "")
                kh = md5_ozet(vuln)
                if not (60 <= len(vuln) <= 1500) or not kh or kh in gorulen:
                    continue
                gorulen.add(kh)
                sayac += 1
                sonuc.append({
                    "id": f"mitre:{sayac:04d}", "kaynak": "mitre", "lang": dil,
                    "filename": f"mitre_{sayac:04d}{UZANTI[dil]}", "hash": f"mitre_{w.attrib['ID']}_{ex_idx}",
                    "cve": f"MITRE-{sayac:04d}", "cwes": [cid], "aile": cwe_ailesi(cid),
                    "cwe_names": f"{cid} ({cwe_isim.get(cid, '')})",
                    "vuln": vuln, "fixed": fixed, "diff": fark_ozeti(vuln, fixed),
                })
    return kopyalari_ele(sonuc, 0.80)


def cvefixes_yukle(cwe_isim, gorulen):
    if not os.path.exists(DB_YOLU):
        return []
    con = sqlite3.connect(DB_YOLU)
    hash_cve = defaultdict(set)
    for cve, h in con.execute("SELECT cve_id, hash FROM fixes"):
        if cve and h:
            hash_cve[h].add(cve)
    cve_cwe = defaultdict(set)
    for cve, cw in con.execute("SELECT cve_id, cwe_id FROM cwe_classification"):
        if cw in KANONIK_CWE:
            cve_cwe[cve].add(cw)

    commit_say = Counter()
    for (h,) in con.execute("SELECT f.hash FROM method_change m JOIN file_change f ON m.file_change_id = f.file_change_id WHERE m.before_change = 'True'"):
        commit_say[h] += 1

    ciftler = defaultdict(dict)
    sorgu = "SELECT m.method_change_id, m.file_change_id, m.name, m.code, m.before_change, f.hash, f.filename, f.programming_language FROM method_change m JOIN file_change f ON m.file_change_id = f.file_change_id WHERE f.programming_language IN ({})".format(",".join(f"'{d}'" for d in DILLER))
    for mid, fid, ad, kod, once, h, fn, dil in con.execute(sorgu):
        if commit_say[h] != 1 or any(x in (fn or "").lower() for x in ("test", "spec", "mock")):
            continue
        ciftler[(fid, ad, h)]["vuln" if once == "True" else "fixed"] = kod
        ciftler[(fid, ad, h)].update({"mid": mid, "lang": dil})

    sonuc, dil_say = [], Counter()
    for (fid, _, h), d in ciftler.items():
        dil = d.get("lang", "")
        if dil_say[dil] >= (75 if dil in ("C", "C++") else 120) or not d.get("vuln") or not d.get("fixed"):
            continue
        vuln, fixed = temizle(d["vuln"]), temizle(d["fixed"])
        fark = fark_ozeti(vuln, fixed)
        cveler = sorted(hash_cve.get(h, ()))
        cweler = sorted({kanonik_yap(w) for cv in cveler for w in cve_cwe.get(cv, ()) if dil_icin_gecerli_cwe(w, dil)})
        kh = md5_ozet(vuln)
        if not (70 <= len(vuln) <= 1350) or len(fark) < 15 or len(cweler) != 1 or not kh or kh in gorulen:
            continue
        gorulen.add(kh)
        dil_say[dil] += 1
        cid = cweler[0]
        sonuc.append({
            "id": f"cvefix:{d['mid']}:{fid}", "kaynak": "cvefixes", "lang": dil,
            "filename": f"cvefix_{fid}{UZANTI[dil]}", "hash": h, "cve": cveler[0],
            "cwes": [cid], "aile": cwe_ailesi(cid), "cwe_names": f"{cid} ({cwe_isim.get(cid, '')})",
            "vuln": vuln, "fixed": fixed, "diff": fark,
        })
    return kopyalari_ele(sonuc, 0.80)


def cakisma_var_mi(aday, diger, tok_map):
    ta = tok_map[aday["id"]]
    return any(aday["cve"] == d["cve"] or aday["hash"] == d["hash"] or jaccard(ta, tok_map[d["id"]]) >= JACCARD_SINIR for d in diger)


def ana():
    random.seed(42)
    cwe_isim, _ = cwe_bilgileri_yukle()
    gorulen = set()

    tum = (
        seccodeplt_yukle(cwe_isim, gorulen)
        + cwe_dpo_yukle(cwe_isim, gorulen)
        + securityeval_yukle(cwe_isim, gorulen)
        + mitre_yukle(cwe_isim, gorulen)
        + cvefixes_yukle(cwe_isim, gorulen)
    )
    random.shuffle(tum)
    tok_map = {k["id"]: token_seti(k["vuln"]) for k in tum}

    cwe_gruplari = defaultdict(list)
    for k in tum:
        cwe_gruplari[k["cwes"][0]].append(k)

    kb_list, train_list, test_list = [], [], []
    for cid, liste in sorted(cwe_gruplari.items()):
        liste.sort(key=lambda x: (0 if x["lang"] not in ("C", "C++") else 1, 1 if x["kaynak"] == "cwe_dpo" else 0))
        hedef_test = min(4, max(2, len(liste) // 10))
        dil_say = Counter()

        for k in liste:
            kb_cwe = sum(1 for x in kb_list if x["cwes"][0] == cid)
            test_cwe = sum(1 for x in test_list if x["cwes"][0] == cid)
            if kb_cwe < 2 and not cakisma_var_mi(k, test_list + train_list, tok_map):
                k["split"] = "kb"
                kb_list.append(k)
            elif test_cwe < hedef_test and dil_say[k["lang"]] < 2 and not cakisma_var_mi(k, kb_list + train_list, tok_map):
                k["split"] = "test"
                test_list.append(k)
                dil_say[k["lang"]] += 1
            elif kb_cwe < 75 and not cakisma_var_mi(k, test_list + train_list, tok_map):
                k["split"] = "kb"
                kb_list.append(k)
            elif not cakisma_var_mi(k, test_list + kb_list, tok_map):
                k["split"] = "train"
                train_list.append(k)

    son = kb_list + train_list + test_list
    with open("veri_cokdilli.json", "w", encoding="utf-8") as f:
        json.dump(son, f, ensure_ascii=False, indent=1)

    with open("train_set.jsonl", "w", encoding="utf-8") as f:
        for k in train_list:
            f.write(json.dumps({"id": k["id"], "lang": k["lang"], "cwes": k["cwes"], "vuln": k["vuln"], "fixed": k["fixed"]}, ensure_ascii=False) + "\n")

    print(f"Toplam sızıntısız kayıt: {len(son)}")
    for ad, lst in (("kb", kb_list), ("train", train_list), ("test", test_list)):
        diller = ", ".join(f"{d}:{n}" for d, n in Counter(x["lang"] for x in lst).most_common(10))
        print(f"  {ad:5}: {len(lst):4} kayıt ({len({x['cwes'][0] for x in lst})} CWE) | {diller}")


if __name__ == "__main__":
    ana()
