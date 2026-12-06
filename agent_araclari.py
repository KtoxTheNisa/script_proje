import ast
import re
import stat
import time
from collections import Counter
from pathlib import Path

from ortak import PROJE_DIZIN, UZANTI_DIL, dil_bul, yerel_ollama


AZAMI_DOSYA = 128 * 1024
AZAMI_SATIR = 80
AZAMI_METIN = 4000


def kaynak_satirlari(kod):
    satirlar = kod.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    return satirlar[:-1] if not satirlar[-1] else satirlar


def _bagli_adlar(dugumler):
    baglar = []
    for dugum in dugumler:
        if isinstance(dugum, ast.Name) and isinstance(dugum.ctx, (ast.Store, ast.Del)):
            baglar.append(dugum.id)
        elif isinstance(dugum, ast.arg):
            baglar.append(dugum.arg)
        elif isinstance(dugum, ast.alias):
            baglar.append(dugum.asname or dugum.name.split(".")[0])
        elif isinstance(dugum, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.ExceptHandler)):
            baglar.append(dugum.name)
        elif type(dugum).__name__ in ("MatchAs", "MatchStar", "MatchMapping"):
            baglar.append(getattr(dugum, "name", getattr(dugum, "rest", None)))
    return Counter(baglar)


def _ast_bulgulari(agac, kapsamlar):
    """Yalnızca kaynağı ve hedefi AST üzerinde izlenebilen dar kalıpları tanır."""
    dugumler = list(ast.walk(agac))
    baglar = _bagli_adlar(dugumler)
    if "*" in baglar:
        return
    modul = {
        ad.name
        for ifade in agac.body if isinstance(ifade, ast.Import)
        for ad in ifade.names if ad.asname is None and baglar[ad.name] == 1
    }
    if any(isinstance(n, ast.Attribute) and isinstance(n.ctx, (ast.Store, ast.Del))
           for n in dugumler):
        return
    flask_request = baglar["request"] == 1 and any(
        isinstance(ifade, ast.ImportFrom) and ifade.level == 0 and ifade.module == "flask"
        and any(ad.name == "request" and ad.asname is None for ad in ifade.names)
        for ifade in agac.body
    )

    def dis_girdi(dugum):
        if not isinstance(dugum, ast.Call):
            return False
        ad = dugum.func
        return (
            isinstance(ad, ast.Name) and ad.id == "input" and "input" not in baglar
        ) or (
            flask_request and isinstance(ad, ast.Attribute) and ad.attr == "get"
            and isinstance(ad.value, ast.Attribute) and ad.value.attr in ("args", "form")
            and isinstance(ad.value.value, ast.Name) and ad.value.value.id == "request"
        )

    for kapsam in kapsamlar:
        kaynaklar = {}
        yerel_adlar = _bagli_adlar(ast.walk(kapsam))
        for ifade in kapsam.body:
            for deger in ast.walk(ifade):
                if not isinstance(deger, ast.Call) or not deger.args:
                    continue
                fonk = deger.func
                ilk_arg = deger.args[0]
                cwe = None
                if isinstance(fonk, ast.Name) and fonk.id == "eval" and "eval" not in baglar:
                    cwe = "CWE-94"
                    girdiler = [ilk_arg]
                elif (
                    "subprocess" in modul and isinstance(fonk, ast.Attribute)
                    and isinstance(fonk.value, ast.Name) and fonk.value.id == "subprocess"
                    and fonk.attr in ("run", "call", "check_call", "check_output", "Popen")
                    and any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True
                            for k in deger.keywords)
                ):
                    cwe = "CWE-78"
                    girdiler = (
                        [p.value for p in ilk_arg.values if isinstance(p, ast.FormattedValue)
                         and p.format_spec is None and p.conversion == -1]
                        if isinstance(ilk_arg, ast.JoinedStr) else [ilk_arg]
                    )
                if cwe:
                    for girdi in girdiler:
                        kaynak = kaynaklar.get(girdi.id) if isinstance(girdi, ast.Name) else girdi
                        if dis_girdi(kaynak):
                            yield cwe, kaynak.lineno, deger.lineno
                            break
            if isinstance(ifade, ast.Assign) and len(ifade.targets) == 1:
                hedef = ifade.targets[0]
                deger = ifade.value
                if isinstance(hedef, ast.Name) and yerel_adlar[hedef.id] == 1 and dis_girdi(deger):
                    kaynaklar[hedef.id] = deger


BULGU_METINLERI = {
    "CWE-78": (
        "Dış girdinin shell=True ile çalışan subprocess çağrısına aktarıldığı AST üzerinde görüldü.",
        "Girdiyi doğrula ve komutu shell=False ile sabit bir program ve ayrı argümanlar olarak çağır.",
    ),
    "CWE-94": (
        "Dış girdinin doğrudan eval çağrısına aktarıldığı AST üzerinde görüldü.",
        "Girdiyi beklenen biçime uygun bir ayrıştırıcıyla işle.",
    ),
}

KABUK_KOMUTLARI = frozenset({
    "sh", "bash", "dash", "zsh", "ksh", "csh", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh",
})


def guvenli_yapi_mi(cwe, dil, kod, satir=None):
    """Bilinen güvenli yapılar için deterministik yanlış-pozitif filtresi.

    Yalnızca ilgili CWE'nin hedeflenen satırda (veya tüm dosyada) teknik olarak
    oluşmasının imkânsız olduğu statik olarak kanıtlandığında True döner.
    """
    if not kod or not cwe:
        return False

    if cwe == "CWE-89" and dil == "Python":
        try:
            agac = ast.parse(kod)
        except SyntaxError:
            return False
        exec_cagrilari = [
            n for n in ast.walk(agac)
            if isinstance(n, ast.Call)
            and isinstance(n.func, ast.Attribute)
            and n.func.attr in ("execute", "executemany")
            and (satir is None or n.lineno <= satir <= (getattr(n, "end_lineno", n.lineno) or n.lineno))
        ]
        if not exec_cagrilari:
            return False
        return all(
            bool(c.args)
            and isinstance(c.args[0], ast.Constant)
            and isinstance(c.args[0].value, str)
            for c in exec_cagrilari
        )

    if cwe == "CWE-78" and dil == "Python":
        try:
            agac = ast.parse(kod)
        except SyntaxError:
            return False
        for n in ast.walk(agac):
            if isinstance(n, ast.Call):
                if isinstance(n.func, ast.Name) and n.func.id in ("eval", "exec"):
                    return False
                if isinstance(n.func, ast.Attribute) and n.func.attr in ("system", "popen"):
                    return False
        sub_cagrilari = [
            n for n in ast.walk(agac)
            if isinstance(n, ast.Call)
            and isinstance(n.func, ast.Attribute)
            and isinstance(n.func.value, ast.Name)
            and n.func.value.id == "subprocess"
            and n.func.attr in ("run", "call", "check_call", "check_output", "Popen")
            and (satir is None or n.lineno <= satir <= (getattr(n, "end_lineno", n.lineno) or n.lineno))
        ]
        if not sub_cagrilari:
            return False
        for c in sub_cagrilari:
            for kw in c.keywords:
                if kw.arg == "shell" and not (isinstance(kw.value, ast.Constant) and kw.value.value is False):
                    return False
            if not c.args or not isinstance(c.args[0], (ast.List, ast.Tuple)) or not c.args[0].elts:
                return False
            ilk = c.args[0].elts[0]
            if not (isinstance(ilk, ast.Constant) and isinstance(ilk.value, str)):
                return False
            program = Path(ilk.value.replace("\\", "/")).name.lower()
            if program in KABUK_KOMUTLARI:
                return False
        return True

    if cwe == "CWE-79" and dil in ("JavaScript", "TypeScript"):
        tehlikeli = re.search(
            r"\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write|document\.writeln|"
            r"dangerouslySetInnerHTML|v-html|eval|Function)\b|javascript\s*:|\.\s*(?:href|src)\s*=",
            kod,
        )
        if tehlikeli:
            return False
        hedef_metin = kod
        if satir is not None:
            satirlar = kaynak_satirlari(kod)
            if not (1 <= satir <= len(satirlar)):
                return False
            hedef_metin = satirlar[satir - 1]
        return bool(re.search(r"\.\s*(?:textContent|innerText)\s*=", hedef_metin))

    if cwe in ("CWE-22", "CWE-287", "CWE-863") and dil == "Python":
        try:
            agac = ast.parse(kod)
        except SyntaxError:
            return False
        kanonik = any(
            isinstance(n, ast.Call)
            and isinstance(n.func, ast.Attribute)
            and n.func.attr in ("realpath", "resolve")
            for n in ast.walk(agac)
        )
        onek_kontrol = any(
            isinstance(n, ast.If)
            and any(
                isinstance(alt, ast.Call)
                and isinstance(alt.func, ast.Attribute)
                and alt.func.attr in ("startswith", "is_relative_to", "commonpath")
                for alt in ast.walk(n.test)
            )
            and any(isinstance(b, (ast.Raise, ast.Return)) for b in n.body)
            for n in ast.walk(agac)
        )
        if kanonik and onek_kontrol:
            if cwe == "CWE-22":
                return True
            if not re.search(
                r"\b(?:auth|login|password|token|session|role|admin|permission|user_id|current_user)\b",
                kod, re.I,
            ):
                return True

    return False


class AnalizAraclari:
    def __init__(self, rag, kod="", dosya_adi="", *, dil_ipucu="", kok=PROJE_DIZIN):
        self.rag = rag
        self.kok = Path(kok).resolve()
        if dosya_adi:
            self.hedef = self._yol(dosya_adi).relative_to(self.kok).as_posix()
            self.kod = self._icerik(self.hedef)
        else:
            self.hedef = "Sohbet girdisi"
            if len(kod.encode("utf-8")) > AZAMI_DOSYA:
                raise ValueError("Sohbet girdisi 128 KiB sınırını aşıyor.")
            self.kod = kod
        diller = {dil.lower(): dil for dil in UZANTI_DIL.values()}
        ipucu = dil_ipucu.lower()
        self.dil = diller.get(ipucu) or UZANTI_DIL.get(f".{ipucu}") or dil_bul(self.kod, self.hedef)
        self.kanitlar = {}
        self.bulgular = {}
        self.rag_ornekleri = []
        self.baslangic_sonuc = None
        self._rag_sorgulari = {}

    def _yol(self, dosya):
        if not isinstance(dosya, str) or not dosya:
            raise ValueError("Geçersiz kaynak dosya adı.")
        try:
            yol = self.kok / dosya
            goreli = yol.relative_to(self.kok)
        except ValueError as hata:
            raise ValueError("Dosya analiz kapsamının dışında.") from hata
        if ".." in goreli.parts:
            raise ValueError("Dosya analiz kapsamının dışında.")
        if not goreli.parts or yol.suffix.lower() not in UZANTI_DIL or any(p.startswith(".") or ":" in p for p in goreli.parts):
            raise ValueError("Yalnızca proje içindeki kaynak kod dosyaları okunabilir.")
        katman = self.kok
        for parca in goreli.parts:
            katman = katman / parca
            try:
                bilgi = katman.lstat()
            except OSError as hata:
                raise ValueError("Kaynak dosya bulunamadı.") from hata
            if stat.S_ISLNK(bilgi.st_mode) or getattr(bilgi, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                raise ValueError("Dosya bağlantıları analiz kapsamının dışında.")
        if not stat.S_ISREG(bilgi.st_mode):
            raise ValueError("Kaynak dosya bulunamadı.")
        return yol

    def _icerik(self, dosya):
        if dosya == self.hedef == "Sohbet girdisi":
            return self.kod
        try:
            with self._yol(dosya).open("rb") as f:
                veri = f.read(AZAMI_DOSYA + 1)
            if len(veri) > AZAMI_DOSYA:
                raise ValueError("Kaynak dosya 128 KiB sınırını aşıyor.")
            return veri.decode("utf-8-sig")
        except (OSError, UnicodeError) as hata:
            raise ValueError("Kaynak dosya UTF-8 olarak okunamadı.") from hata

    def _kaynak(self, dosya):
        if not isinstance(dosya, str):
            raise ValueError("Geçersiz kaynak dosya adı.")
        dosya = dosya or self.hedef
        if self.hedef == "Sohbet girdisi":
            if dosya != self.hedef and (".." in dosya or "/" in dosya or "\\" in dosya or ":" in dosya):
                raise ValueError("Sohbet analizinde yalnızca gönderilen kod okunabilir.")
            return self.hedef, self.kod
        dosya = self._yol(dosya).relative_to(self.kok).as_posix()
        return dosya, self.kod if dosya == self.hedef else self._icerik(dosya)

    def _kanit(self, dosya, ilk, satirlar):
        kimlik = f"K{len(self.kanitlar) + 1}"
        sonuc = {"id": kimlik, "dosya": dosya, "ilk": ilk, "son": ilk + len(satirlar) - 1,
                 "dil": self.dil if dosya == self.hedef else dil_bul("", dosya),
                 "kod": "\n".join(f"{no} | {satir}" for no, satir in enumerate(satirlar, ilk))}
        self.kanitlar[kimlik] = sonuc
        return sonuc

    def kod_oku(self, dosya="", baslangic=1, bitis=None):
        if bitis is None and type(baslangic) is int:
            bitis = baslangic + 39
        if type(baslangic) is not int or type(bitis) is not int or not 1 <= baslangic <= bitis < baslangic + AZAMI_SATIR:
            raise ValueError("Geçersiz satır aralığı. Bir çağrıda en fazla 80 satır okunabilir.")
        dosya, kod = self._kaynak(dosya)
        satirlar = []
        uzunluk = 0
        for satir in kaynak_satirlari(kod)[baslangic - 1:bitis]:
            if uzunluk + len(satir) > AZAMI_METIN:
                break
            satirlar.append(satir)
            uzunluk += len(satir) + 1
        if not satirlar:
            return {"not": "Aralıkta gösterilebilen kaynak satırı yok."}
        return self._kanit(dosya, baslangic, satirlar)

    def sembol_ara(self, sembol, dosya=""):
        if not isinstance(sembol, str) or not sembol.isidentifier() or len(sembol) > 80:
            raise ValueError("Geçersiz sembol adı.")
        dosya, kod = self._kaynak(dosya)
        desen = re.compile(r"(?<!\w)" + re.escape(sembol) + r"(?!\w)")
        eslesmeler = []
        for no, satir in enumerate(kaynak_satirlari(kod), 1):
            if len(satir) <= 300 and desen.search(satir):
                eslesmeler.append(self._kanit(dosya, no, [satir]))
                if len(eslesmeler) == 8:
                    break
        return {"eslesmeler": eslesmeler}

    def cagrilari_incele(self, dosya="", fonksiyon=""):
        if not isinstance(fonksiyon, str) or (fonksiyon and not fonksiyon.isidentifier()):
            raise ValueError("Geçersiz fonksiyon adı.")
        dosya, kod = self._kaynak(dosya)
        dil = self.dil if dosya == self.hedef else dil_bul(kod, dosya)
        if dil != "Python":
            return {"not": "Çağrı inceleme yalnızca Python için kullanılabilir."}
        try:
            agac = ast.parse(kod)
        except (SyntaxError, ValueError, RecursionError):
            return {"not": "Python AST üretilemedi."}
        satirlar = kaynak_satirlari(kod)
        kapsamlar = [agac] if not fonksiyon else [
            n for n in ast.walk(agac)
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == fonksiyon
        ]
        dogrulama_kapsami = kapsamlar if fonksiyon else [
            agac, *(n for n in ast.walk(agac) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)))
        ]
        bulgular = []
        for cwe, kaynak, hedef in _ast_bulgulari(agac, dogrulama_kapsami):
            if any(len(satirlar[no - 1]) > 300 for no in (kaynak, hedef)):
                continue
            yol = [self._kanit(dosya, no, [satirlar[no - 1]])["id"] for no in dict.fromkeys([kaynak, hedef])]
            kimlik = f"B{len(self.bulgular) + 1}"
            gerekce, duzeltme = BULGU_METINLERI[cwe]
            bulgu = {"id": kimlik, "cwe": cwe, "kanit_yolu": yol, "gerekce": gerekce, "duzeltme": duzeltme}
            self.bulgular[kimlik] = bulgu
            bulgular.append(bulgu)
            if len(bulgular) == 4:
                break
        cagrilar = []
        for kapsam in kapsamlar:
            for dugum in ast.walk(kapsam):
                if not isinstance(dugum, ast.Call):
                    continue
                no = dugum.lineno
                if len(satirlar[no - 1]) <= 300:
                    cagrilar.append(self._kanit(dosya, no, [satirlar[no - 1]]))
                if len(cagrilar) == 8:
                    break
            if len(cagrilar) == 8:
                break
        return {"cagrilar": cagrilar, "dogrulanan_bulgular": bulgular,
                "not": "B kimlikleri yalnızca AST ile doğrulanan doğrudan ilişkileri gösterir."}

    def _rag_getir(self, kod, dil, son_zaman):
        kalan = son_zaman - time.monotonic()
        if kalan <= 0:
            raise TimeoutError
        sorgu = (kod.rstrip("\r\n"), dil)
        if sorgu in self._rag_sorgulari:
            return self._rag_sorgulari[sorgu]
        sonuc = self.rag.ara(kod, dil=dil, top_k=3, istemci=yerel_ollama(kalan))
        if self.baslangic_sonuc is None:
            self.baslangic_sonuc = sonuc
        ornekler = []
        for ornek in sonuc["ornekler"]:
            ozet = {alan: ornek[alan] for alan in ("cve", "lang", "cwe_names", "skor")}
            ornekler.append({**ozet, "kod": ornek["kod"][:600],
                            "yama": (ornek["diff"] or ornek["fixed"])[:500]})
            if ozet not in self.rag_ornekleri:
                self.rag_ornekleri.append(ozet)
        self._rag_sorgulari[sorgu] = ornekler
        return ornekler

    def baslangic_rag(self, son_zaman):
        return self._rag_getir(self.kod, self.dil, son_zaman)

    def rag_ornek_ara(self, dosya="", baslangic=1, bitis=None, *, son_zaman):
        parca = self.kod_oku(dosya, baslangic, bitis)
        if "id" not in parca:
            return parca
        kod = "\n".join(satir.split(" | ", 1)[1] for satir in kaynak_satirlari(parca["kod"]))
        ornekler = self._rag_getir(kod, parca["dil"], son_zaman)
        return {"hedef_parca": parca, "referanslar": ornekler}
