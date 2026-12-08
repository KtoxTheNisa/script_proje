import json
import math
import os
import re
from collections import Counter, defaultdict

import numpy as np

from ortak import (
    CWE_AILE,
    DB_KLASOR,
    VARSAYILAN_EMB,
    VARSAYILAN_LLM,
    cwe_bilgileri_yukle,
    dil_bul,
    dil_icin_gecerli_cwe,
    embedding_metni_olustur,
    kanonik_yap,
    ollama_secenekleri,
    yerel_ollama,
)

SINIF_LISTESI = sorted(CWE_AILE.keys())
KARDES_DIL = {"TypeScript": "JavaScript", "C": "C++", "C++": "C"}
AYNI_DIL_PAYI = 1
AYNI_DIL_ESIK = 0.06
HIBRIT_AGIRLIK = 0.30
KNN_OY_SAYISI = 13
ONCELIK_US = 0.45
TOK_DESEN = re.compile(r"[A-Za-z_][A-Za-z0-9_]{1,35}|CWE-\d+")
CAGRI_DESEN = re.compile(r"([A-Za-z_][A-Za-z0-9_]{1,24})\s*(?:\.|->|::)\s*([A-Za-z_][A-Za-z0-9_]{1,24})")
CAMEL_DESEN = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?=[A-Z][a-z]|\b)|\d+")
QWEN3_SORGU_ONEK = (
    "Instruct: Given a source code snippet, retrieve similar source code examples "
    "that exhibit the same CWE security vulnerability root cause.\nQuery: "
)


def _kod_belirtecleri(kod, dil=""):
    """Kod-farkındalıklı belirteçleyici: ham belirteçler + camelCase/snake_case alt-parçaları + API çağrı bigramları."""
    metin = kod or ""
    toks = []
    for ham in TOK_DESEN.findall(metin):
        low = ham.lower()
        toks.append(low)
        if "_" in ham or any(c.isupper() for c in ham[1:]):
            for parca in ham.split("_"):
                if not parca:
                    continue
                for alt in CAMEL_DESEN.findall(parca):
                    al = alt.lower()
                    if len(al) >= 2 and al != low:
                        toks.append(al)
    for a, b in CAGRI_DESEN.findall(metin):
        toks.append(f"{a.lower()}.{b.lower()}")
    if dil:
        toks.append(f"__lang_{dil.lower()}__")
    return toks


class VulnRAG:
    def __init__(self, db_klasor=DB_KLASOR, llm_model=VARSAYILAN_LLM, emb_model=VARSAYILAN_EMB):
        self.llm_model = llm_model
        self.emb_model = emb_model
        self.cwe_isim, self.cwe_aciklama = cwe_bilgileri_yukle()

        json_yol = os.path.join(db_klasor, "kayitlar.json")
        kayit_ayar = {}
        if os.path.exists(json_yol):
            try:
                with open(json_yol, encoding="utf-8") as f:
                    kayit_ayar = json.load(f).get("config") or {}
            except Exception:
                kayit_ayar = {}

        try:
            if not os.path.exists(os.path.join(db_klasor, "chroma.sqlite3")):
                raise FileNotFoundError("chroma.sqlite3 yok; taşınabilir .npz yedeği kullanılacak")
            import chromadb
            from chromadb.config import Settings
            istemci = chromadb.PersistentClient(path=db_klasor, settings=Settings(anonymized_telemetry=False))
            veri = istemci.get_collection("kod_kb").get(include=["embeddings", "documents", "metadatas"])
            ham_vektorler = veri["embeddings"]
            self.kod_docs = veri["documents"]
            self.kod_meta = veri["metadatas"]
        except Exception:
            npz_yol = os.path.join(db_klasor, "vektorler.npz")
            ham_vektorler = np.load(npz_yol)["embeddings"]
            with open(json_yol, encoding="utf-8") as f:
                yedek = json.load(f)
            self.kod_docs = yedek["documents"]
            self.kod_meta = yedek["metadatas"]

        m = np.array(ham_vektorler, dtype=np.float32)
        norm = np.linalg.norm(m, axis=1, keepdims=True)
        norm[norm == 0] = 1.0
        self.vektorler = m / norm
        self.kod_diller = np.array([meta.get("lang", "") for meta in self.kod_meta])
        self.use_instr = bool(kayit_ayar.get("use_instr", "qwen3" in (self.emb_model or "").lower()))
        self.hybrid_w = float(kayit_ayar.get("hybrid_w", HIBRIT_AGIRLIK))
        self.knn_k = int(kayit_ayar.get("knn_k", KNN_OY_SAYISI))
        self.prior_pow = float(kayit_ayar.get("prior_pow", ONCELIK_US))
        self.cwe_sayim = Counter(
            kanonik_yap(meta["cwes"].split(",")[0])
            for meta in self.kod_meta
            if meta.get("cwes")
        )
        self._tfidf_kur()

    def _tfidf_kur(self):
        n = len(self.kod_docs)
        df = Counter()
        belge_tf = []
        belge_uzun = []
        for belge, meta in zip(self.kod_docs, self.kod_meta):
            toks = _kod_belirtecleri(belge, meta.get("lang", ""))
            belge_uzun.append(max(len(toks), 1))
            say = Counter(toks)
            belge_tf.append(say)
            for t in say:
                df[t] += 1
        avgdl = sum(belge_uzun) / max(n, 1)
        ust_df = max(2, int(0.85 * n))
        self.idf = {
            t: math.log((n - f + 0.5) / (f + 0.5) + 1.0)
            for t, f in df.items()
            if 2 <= f <= ust_df
        }
        self.ters_indeks = defaultdict(list)
        for i, say in enumerate(belge_tf):
            db = 1.5 * (0.25 + 0.75 * belge_uzun[i] / avgdl)
            w = {t: self.idf[t] * (cnt * 2.5) / (cnt + db) for t, cnt in say.items() if t in self.idf}
            norm = math.sqrt(sum(v * v for v in w.values())) or 1.0
            for t, v in w.items():
                self.ters_indeks[t].append((i, v / norm))

    def _tfidf_skorla(self, kod, dil=""):
        say = Counter(_kod_belirtecleri(kod, dil))
        w = {t: (1.0 + math.log(cnt)) * self.idf[t] for t, cnt in say.items() if t in self.idf}
        norm = math.sqrt(sum(v * v for v in w.values())) or 1.0
        skorlar = np.zeros(len(self.kod_docs), dtype=np.float32)
        for t, v in w.items():
            qv = v / norm
            for di, dv in self.ters_indeks.get(t, ()):
                skorlar[di] += qv * dv
        return skorlar

    def embed_kod(self, kod, dil="", *, istemci=None):
        metin = embedding_metni_olustur(kod, dil)
        if getattr(self, "use_instr", False):
            metin = QWEN3_SORGU_ONEK + metin
        istemci = istemci if istemci is not None else yerel_ollama()
        sonuc = istemci.embed(model=self.emb_model, input=metin[:4200], options=ollama_secenekleri())
        v = np.array(sonuc["embeddings"][0], dtype=np.float32)
        norm = float(np.linalg.norm(v))
        return v / norm if norm > 0 else v

    def ara(self, kod, dil="", top_k=3, *, istemci=None, min_ayni_dil=AYNI_DIL_PAYI):
        """Kullanıcının kodunu embed edip hibrit (np.dot + TF-IDF) ve aynı-dil kontenjanıyla en benzer örnekleri bulur."""
        dil = dil or dil_bul(kod)
        sorgu_vektoru = self.embed_kod(kod, dil, istemci=istemci)

        skorlar = np.dot(self.vektorler, sorgu_vektoru)
        hibrit_w = float(getattr(self, "hybrid_w", 0.0))
        if hibrit_w > 0 and getattr(self, "idf", None):
            skorlar = (1.0 - hibrit_w) * skorlar + hibrit_w * self._tfidf_skorla(kod, dil)
        sirali_indeksler = np.argsort(skorlar)[::-1]

        en_yakin = []
        gorulen_cve = set()
        knn_k = max(top_k, int(getattr(self, "knn_k", top_k)))

        def ekle(idx):
            m = self.kod_meta[int(idx)]
            if m["cve"] in gorulen_cve:
                return False
            cweler = [kanonik_yap(x) for x in m["cwes"].split(",") if x.strip() and dil_icin_gecerli_cwe(x, dil)]
            if not cweler:
                return False
            gorulen_cve.add(m["cve"])
            en_yakin.append({
                "skor": float(skorlar[idx]),
                "cve": m["cve"],
                "lang": m["lang"],
                "cwes": cweler,
                "cwe_names": m["cwe_names"],
                "kod": self.kod_docs[int(idx)],
                "fixed": m.get("fixed", ""),
                "diff": m.get("diff", ""),
            })
            return True

        # Aynı dilde (veya kardeş dilde) en iyi eşleşmeye yakın örnekler varsa en az min_ayni_dil adetini garanti et
        if dil and dil != "Kod" and min_ayni_dil > 0 and len(sirali_indeksler):
            en_iyi = float(skorlar[sirali_indeksler[0]])
            kardes = KARDES_DIL.get(dil, "")
            hedef_diller = {dil, kardes} - {""}
            for idx in sirali_indeksler:
                if float(skorlar[idx]) < en_iyi - AYNI_DIL_ESIK:
                    break
                if self.kod_diller[int(idx)] not in hedef_diller:
                    continue
                ekle(idx)
                if len(en_yakin) >= min(min_ayni_dil, knn_k):
                    break

        for idx in sirali_indeksler:
            if len(en_yakin) >= knn_k:
                break
            ekle(idx)

        en_yakin.sort(key=lambda o: o["skor"], reverse=True)

        # Yalnızca bulunan en yakın komşuların skor ve ters sınıf-frekansı kalibrasyonlu CWE sırası
        prior_pow = float(getattr(self, "prior_pow", 0.0))
        cwe_sayim = getattr(self, "cwe_sayim", None)
        oy = defaultdict(float)
        for sira, orn in enumerate(en_yakin[:knn_k]):
            for cw in orn["cwes"]:
                carpan = (cwe_sayim[cw] ** (-prior_pow)) if (prior_pow > 0 and cwe_sayim and cwe_sayim.get(cw, 0) > 0) else 1.0
                oy[cw] += (max(orn["skor"], 0.0) / (sira + 1)) * carpan
        rag_cwe = [c for c, _ in sorted(oy.items(), key=lambda x: x[1], reverse=True)[:3]]

        cwe_ornek = {}
        for idx in sirali_indeksler[:120]:
            m = self.kod_meta[int(idx)]
            cweler = [kanonik_yap(x) for x in m["cwes"].split(",") if x.strip() and dil_icin_gecerli_cwe(x, dil)]
            if not cweler or cweler[0] in cwe_ornek:
                continue
            cwe_ornek[cweler[0]] = {
                "skor": float(skorlar[idx]),
                "cve": m["cve"],
                "lang": m["lang"],
                "cwe": cweler[0],
                "cwe_names": m["cwe_names"],
                "kod": self.kod_docs[int(idx)],
                "diff": m.get("diff", ""),
            }
            if len(cwe_ornek) >= 12:
                break

        return {
            "dil": dil,
            "ornekler": en_yakin[:top_k],
            "knn_cwe": rag_cwe,
            "cwe_ornek": cwe_ornek,
        }

    def gecerli_cwe_listesi(self, dil):
        return "\n".join(
            f"- {cw}: {self.cwe_isim.get(cw, '')}"
            for cw in SINIF_LISTESI
            if cw in self.cwe_isim and dil_icin_gecerli_cwe(cw, dil)
        )

    def analiz_promptu(self, kullanici_mesaji, arama_sonucu):
        dil = arama_sonucu["dil"]
        ornek_bloklari = []
        for i, o in enumerate(arama_sonucu["ornekler"], 1):
            cozum = ""
            if o.get("diff"):
                cozum = f"\nFix Diff:\n{o['diff'][:320]}"
            elif o.get("fixed"):
                cozum = f"\nPatched Code:\n{o['fixed'][:320]}"
            ornek_bloklari.append(
                f"Example {i} [{o['cve']} | {o['lang']} | {o['cwe_names']} | np.dot={o['skor']:.3f}]:\n"
                f"{o['kod'][:780]}{cozum}"
            )
        ornek_metni = "\n\n".join(ornek_bloklari)
        cwe_referans = self.gecerli_cwe_listesi(dil)

        return f"""You are an application security auditor. Refer to the {len(arama_sonucu['ornekler'])} similar vulnerability examples retrieved from the vector database (np.dot) and analyze the TARGET CODE in English.

=== SIMILAR EXAMPLES FROM VECTOR DB (np.dot) ===
{ornek_metni}

=== CWE REFERENCE LIST ===
{cwe_referans}

=== TARGET CODE ({dil}) ===
{kullanici_mesaji[:5000]}

INSTRUCTIONS:
1. Assume external inputs, HTTP parameters, file paths, and function arguments can carry untrusted or invalid values unless explicitly validated inside TARGET CODE.
2. Write `**Explanation**` first (1-2 short sentences) comparing TARGET CODE with the retrieved SIMILAR EXAMPLES and their `Fix Diff`: mark `Safe` ONLY when explicit parameterization or sanitization (such as SQL `?` placeholders with tuple arguments) already neutralizes the flaw shown in `Fix Diff`; note that escaping one sink (e.g., `htmlspecialchars` on output) does NOT neutralize an unparameterized SQL query or other unprotected sink. If any unvalidated input, buffer/pointer/integer issue, hardcoded secret/password, weak crypto/hash, race condition, info exposure, or missing auth check exists, mark `Vulnerable`.
3. In `**CWE**`, if `Safe`, write `None`. If `Vulnerable`, ALWAYS list 3 distinct CWE IDs (`CWE-..., CWE-..., CWE-...`) from CWE REFERENCE LIST: put the #1 root-cause CWE FIRST (matching the retrieved example's CWE when TARGET CODE shares the same flaw pattern, NOT sorted alphabetically), and include other relevant CWEs from the retrieved examples in positions 2-3.
4. In `**Fixed Code**`, provide complete runnable patched `{dil}` code (or `No changes needed.` if Safe).

OUTPUT FORMAT:
**Explanation**: ...
**Status**: `Vulnerable` or `Safe`
**CWE**: CWE-..., CWE-..., CWE-...
**Fixed Code**: ..."""

    def rag_olmadan_prompt(self, kullanici_mesaji, dil):
        cwe_referans = self.gecerli_cwe_listesi(dil)
        return f"""You are an application security auditor. Analyze the TARGET CODE in English for security vulnerabilities. Assume external inputs and function arguments can carry untrusted values unless explicitly validated inside TARGET CODE.

=== CWE REFERENCE LIST ===
{cwe_referans}

=== TARGET CODE ({dil}) ===
{kullanici_mesaji[:5000]}

OUTPUT FORMAT:
**Explanation**: 1-2 short sentences identifying the vulnerable operation or why it is safe.
**Status**: `Vulnerable` or `Safe`
**CWE**: CWE-..., CWE-..., CWE-... (3 comma-separated CWE IDs from CWE REFERENCE LIST if Vulnerable, or `None (Safe)`)
**Fixed Code**: Complete runnable patched code (or `No changes needed.` if Safe)."""

    def hakem_promptu(self, kullanici_mesaji, dil, adaylar, cwe_ornek=None, rag_aciklama="", norag_aciklama=""):
        cwe_ornek = cwe_ornek or {}
        aday_bloklari = []
        for cw in adaylar[:3]:
            nm = self.cwe_isim.get(cw, "")
            desc = (self.cwe_aciklama.get(cw, "") or "")[:220]
            ex = cwe_ornek.get(cw)
            ex_txt = ""
            if ex:
                ex_txt = f"\n  Closest KB pattern ({ex['lang']}, sim={ex['skor']:.3f}): {ex['kod'][:200]}"
                if ex.get("diff"):
                    ex_txt += f"\n  Fix Diff: {ex['diff'][:160]}"
            aday_bloklari.append(f"- **{cw} ({nm})**: {desc}{ex_txt}")
        return (
            f"You are a senior MITRE CWE classification adjudicator. Independent analyses disagreed on the exact primary root-cause CWE for the TARGET CODE ({dil}).\n"
            f"Compare the TARGET CODE strictly against ONLY the competing candidate CWEs below and select the SINGLE most accurate #1 primary root-cause CWE.\n\n"
            f"=== COMPETING CANDIDATE CWEs (Official MITRE Definitions) ===\n" + "\n".join(aday_bloklari) +
            f"\n\n=== PRIOR HYPOTHESES ===\n"
            f"- RAG-grounded hypothesis: {rag_aciklama[:200]}\n"
            f"- Code-only hypothesis: {norag_aciklama[:200]}\n\n"
            f"=== TARGET CODE ({dil}) ===\n{kullanici_mesaji[:4200]}\n\n"
            f"INSTRUCTIONS:\n"
            f"1. Carefully distinguish root cause vs downstream symptom (e.g., CWE-787 out-of-bounds write vs CWE-125 out-of-bounds read vs CWE-190 integer overflow; CWE-287 authentication vs CWE-863 authorization; CWE-78 OS command vs CWE-94 code eval).\n"
            f"2. Rank the candidate CWEs from most accurate primary root cause (#1) to least.\n\n"
            f"OUTPUT FORMAT:\n"
            f"**Explanation**: 1-2 sentences explaining why #1 beats the other candidate(s).\n"
            f"**CWE**: CWE-..., CWE-..., CWE-..."
        )

    def analiz_et(self, kod_veya_mesaj, dosya_adi="", top_k=3, max_tok=1200):
        kod = kod_ayikla(kod_veya_mesaj)
        dil = dil_bul(kod, dosya_adi)
        sonuc = self.ara(kod, dil=dil, top_k=top_k)
        prompt = self.analiz_promptu(kod_veya_mesaj, sonuc)
        yanit = yerel_ollama().chat(
            model=self.llm_model,
            messages=[{"role": "user", "content": prompt}],
            options=ollama_secenekleri(num_ctx=8192, temperature=0, repeat_penalty=1.08, num_predict=max_tok),
        )
        return yanit["message"]["content"].strip(), sonuc

    def analiz_et_ragsiz(self, kod_veya_mesaj, dosya_adi="", max_tok=1200):
        kod = kod_ayikla(kod_veya_mesaj)
        dil = dil_bul(kod, dosya_adi)
        prompt = self.rag_olmadan_prompt(kod_veya_mesaj, dil)
        yanit = yerel_ollama().chat(
            model=self.llm_model,
            messages=[{"role": "user", "content": prompt}],
            options=ollama_secenekleri(num_ctx=8192, temperature=0, repeat_penalty=1.08, num_predict=max_tok),
        )
        return yanit["message"]["content"].strip()


def kod_ayikla(mesaj):
    bloklar = re.findall(r"```[\w\+\-#.]*\s*\n([\s\S]*?)```", mesaj or "")
    return "\n\n".join(bloklar).strip() if bloklar else (mesaj or "").strip()
