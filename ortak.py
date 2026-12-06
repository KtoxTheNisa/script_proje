import csv
import difflib
import ipaddress
import os
import re
from urllib.parse import urlsplit

os.environ.setdefault("ANONYMIZED_TELEMETRY", "False")


def yerel_ollama(timeout=180):
    import ollama
    from httpx import Timeout

    adres = (os.environ.get("OLLAMA_HOST") or "127.0.0.1:11434").strip()
    semasiz = "://" not in adres
    if semasiz:
        adres = "http://" + adres
    parcalar = urlsplit(adres)
    sunucu = parcalar.hostname
    try:
        loopback = ipaddress.ip_address(sunucu).is_loopback
    except ValueError:
        loopback = sunucu == "localhost"
    if (
        parcalar.scheme not in ("http", "https") or not loopback or parcalar.username is not None
        or parcalar.path not in ("", "/") or parcalar.query or parcalar.fragment
    ):
        raise ValueError("OLLAMA_HOST yerel bir loopback adresi olmalı.")
    if semasiz and parcalar.port is None:
        adres = f"http://{parcalar.netloc}:11434"
    ayar = Timeout(timeout, connect=min(5, timeout), write=min(10, timeout), pool=min(5, timeout))
    return ollama.Client(host=adres, timeout=ayar, trust_env=False, follow_redirects=False)


def ollama_secenekleri(**ek):
    secenek = dict(ek)
    gpu = os.environ.get("OLLAMA_NUM_GPU", "").strip()
    if gpu.isdigit():
        secenek["num_gpu"] = int(gpu)
    return secenek


VARSAYILAN_LLM = os.environ.get("LLM_MODEL") or "kod-analiz-ft"
VARSAYILAN_EMB = os.environ.get("EMB_MODEL") or "qwen3-emb-06b"
PROJE_DIZIN = os.path.dirname(os.path.abspath(__file__))
DB_KLASOR = os.path.join(PROJE_DIZIN, "vulndb")
CSV_YOLU = os.path.join(PROJE_DIZIN, "1000.csv")

BELLEK_CWE = {"CWE-787", "CWE-125", "CWE-416"}

# Alt CWE numaralarını 23 ana MITRE CWE sınıfında toplar
KANONIK_CWE = {
    "CWE-79": "CWE-79", "CWE-80": "CWE-79", "CWE-83": "CWE-79", "CWE-87": "CWE-79", "CWE-116": "CWE-79",
    "CWE-89": "CWE-89", "CWE-564": "CWE-89",
    "CWE-78": "CWE-78", "CWE-77": "CWE-78", "CWE-88": "CWE-78",
    "CWE-94": "CWE-94", "CWE-95": "CWE-94", "CWE-96": "CWE-94", "CWE-1336": "CWE-94",
    "CWE-22": "CWE-22", "CWE-23": "CWE-22", "CWE-36": "CWE-22", "CWE-59": "CWE-22", "CWE-73": "CWE-22", "CWE-98": "CWE-22", "CWE-99": "CWE-22",
    "CWE-434": "CWE-434",
    "CWE-787": "CWE-787", "CWE-119": "CWE-787", "CWE-120": "CWE-787", "CWE-121": "CWE-787", "CWE-122": "CWE-787", "CWE-124": "CWE-787", "CWE-680": "CWE-787",
    "CWE-125": "CWE-125", "CWE-126": "CWE-125", "CWE-127": "CWE-125",
    "CWE-416": "CWE-416", "CWE-415": "CWE-416",
    "CWE-476": "CWE-476",
    "CWE-190": "CWE-190", "CWE-191": "CWE-190", "CWE-193": "CWE-190", "CWE-369": "CWE-190",
    "CWE-200": "CWE-200", "CWE-209": "CWE-200", "CWE-215": "CWE-200", "CWE-319": "CWE-200", "CWE-532": "CWE-200",
    "CWE-287": "CWE-287", "CWE-290": "CWE-287", "CWE-306": "CWE-287", "CWE-307": "CWE-287", "CWE-384": "CWE-287", "CWE-521": "CWE-287", "CWE-522": "CWE-287",
    "CWE-862": "CWE-863", "CWE-863": "CWE-863", "CWE-269": "CWE-863", "CWE-276": "CWE-863", "CWE-284": "CWE-863", "CWE-285": "CWE-863", "CWE-732": "CWE-863",
    "CWE-352": "CWE-352",
    "CWE-502": "CWE-502",
    "CWE-918": "CWE-918",
    "CWE-611": "CWE-611", "CWE-776": "CWE-611",
    "CWE-798": "CWE-798", "CWE-259": "CWE-798", "CWE-321": "CWE-798",
    "CWE-327": "CWE-327", "CWE-310": "CWE-327", "CWE-326": "CWE-327", "CWE-328": "CWE-327", "CWE-295": "CWE-327", "CWE-330": "CWE-327", "CWE-338": "CWE-327",
    "CWE-601": "CWE-601",
    "CWE-362": "CWE-362", "CWE-367": "CWE-362",
    "CWE-400": "CWE-400", "CWE-401": "CWE-400", "CWE-730": "CWE-400", "CWE-770": "CWE-400", "CWE-772": "CWE-400", "CWE-835": "CWE-400", "CWE-1333": "CWE-400",
}

CWE_AILE = {
    "CWE-787": "bellek", "CWE-125": "bellek", "CWE-416": "bellek", "CWE-476": "bellek",
    "CWE-89": "sql_inj",
    "CWE-79": "xss",
    "CWE-78": "komut_kod_inj", "CWE-94": "komut_kod_inj",
    "CWE-22": "dosya_yolu", "CWE-434": "dosya_yolu",
    "CWE-287": "yetki_kimlik", "CWE-863": "yetki_kimlik", "CWE-798": "yetki_kimlik",
    "CWE-352": "csrf",
    "CWE-200": "bilgi_ifsa",
    "CWE-190": "sayi_tasmasi",
    "CWE-400": "kaynak_dos",
    "CWE-502": "deserialization",
    "CWE-611": "xxe",
    "CWE-918": "ssrf",
    "CWE-601": "open_redirect",
    "CWE-362": "yaris_durumu",
    "CWE-327": "kripto",
}

UZANTI_DIL = {
    ".py": "Python", ".c": "C", ".h": "C", ".cpp": "C++", ".cc": "C++", ".hpp": "C++",
    ".js": "JavaScript", ".jsx": "JavaScript", ".ts": "TypeScript", ".tsx": "TypeScript",
    ".php": "PHP", ".java": "Java", ".go": "Go", ".rb": "Ruby", ".cs": "C#", ".sh": "Shell",
}


def kanonik_yap(cwe_id):
    u = (cwe_id or "").strip().upper()
    if re.match(r"^CWE-0+\d+$", u):
        u = "CWE-" + str(int(u.split("-")[1]))
    return KANONIK_CWE.get(u, u)


def cwe_ailesi(cwe_id):
    k = kanonik_yap(cwe_id)
    return CWE_AILE.get(k, k)


def dil_icin_gecerli_cwe(cwe_id, dil):
    """Bellek güvenli dillerde C bellek taşmalarını, dinamik dillerde ise tam sayı taşmasını eler."""
    k = kanonik_yap(cwe_id)
    if k in BELLEK_CWE and dil not in ("C", "C++", "Kod"):
        return False
    if k == "CWE-190" and dil in ("Python", "Ruby", "JavaScript", "TypeScript", "PHP", "Shell"):
        return False
    return True


def dil_bul(kod, dosya_adi=""):
    if dosya_adi:
        _, ext = os.path.splitext(dosya_adi.lower())
        if ext in UZANTI_DIL:
            return UZANTI_DIL[ext]
    k = kod or ""
    if k.lstrip().startswith("#!/bin/bash") or k.lstrip().startswith("#!/bin/sh") or k.lstrip().startswith("#!/usr/bin/env bash"):
        return "Shell"
    if "<?php" in k or "$_GET" in k or "$_POST" in k or "mysqli_" in k:
        return "PHP"
    if re.search(r"\bdef\s+\w+\s*\(.*\):", k) or ("import " in k and "from " in k):
        return "Python"
    if re.search(r"\bfunc\s+", k) and (":=" in k or "package " in k):
        return "Go"
    if re.search(r"\b(public|private|protected)\s+(static\s+)?[\w<>\[\]]+\s+\w+\s*\(", k):
        return "C#" if ("using System" in k or "namespace " in k) else "Java"
    if re.search(r"\b(const|let|var)\s+\w+\s*=", k) or "=>" in k or "require(" in k:
        return "JavaScript"
    if re.search(r"\bdef\s+[\w\.\?]+", k) and re.search(r"\bend\b", k):
        return "Ruby"
    if "std::" in k or "nullptr" in k or "#include <iostream>" in k:
        return "C++"
    if "#include" in k or re.search(r"\b(char|int|void|size_t)\s+\*?\w+\s*\(", k):
        return "C"
    return "Kod"


def yorumlari_temizle(kod):
    """Kod içindeki yorum satırlarını ve docstring'leri regex ile temizler (URL'lerdeki // korunur)."""
    kod = re.sub(r"/\*[\s\S]*?\*/", " ", kod or "")
    kod = re.sub(r"(?m)^\s*(?:'''[\s\S]*?'''|\"\"\"[\s\S]*?\"\"\")\s*$", "", kod)
    kod = re.sub(r"(?m)^\s*(//|#(?!!|include|define|ifdef|ifndef|endif|pragma)).*$", "", kod)
    kod = re.sub(r"(?m)(?<!:)//.*$", "", kod)
    kod = re.sub(r"(?m)\s+#\s+.*$", "", kod)
    return "\n".join(s.rstrip() for s in kod.splitlines() if s.strip())


def embedding_metni_olustur(kod, dil=""):
    dil = dil or dil_bul(kod)
    temiz = yorumlari_temizle(kod)
    return f"Language: {dil}\n{temiz[:2000]}"


def fark_ozeti(vuln, fixed, maks_satir=8):
    if not vuln or not fixed:
        return ""
    v_lines = [s.strip() for s in vuln.splitlines() if s.strip()]
    f_lines = [s.strip() for s in fixed.splitlines() if s.strip()]
    diff = list(difflib.unified_diff(v_lines, f_lines, lineterm="", n=0))
    degisen = [s for s in diff[2:] if (s.startswith("-") or s.startswith("+")) and len(s) > 2]
    return "\n".join(degisen[:maks_satir])[:600]


def cwe_bilgileri_yukle(csv_yolu=CSV_YOLU):
    isimler, aciklamalar = {}, {}
    with open(csv_yolu, encoding="utf-8-sig") as f:
        for r in csv.DictReader(f):
            cid = "CWE-" + r["CWE-ID"].strip()
            isimler[cid] = r["Name"].strip()
            aciklamalar[cid] = f"{r['Name'].strip()}: {(r['Description'] or '').strip()}"
    isimler.setdefault("CWE-352", "Cross-Site Request Forgery (CSRF)")
    return isimler, aciklamalar


def akraba_mi(a, b):
    ka, kb = kanonik_yap(a), kanonik_yap(b)
    return ka == kb or cwe_ailesi(ka) == cwe_ailesi(kb)
