import json
import os
import sys
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from agent import _karari_duzelt, _rapor, _yama, analiz_et
from agent_araclari import AnalizAraclari, guvenli_yapi_mi
from ortak import CWE_AILE, VARSAYILAN_LLM, ollama_secenekleri, yerel_ollama


def _sahte_rag():
    ornekler = [
        {"cve": f"ornek-{i}", "lang": "Python", "cwe_names": "CWE-89", "skor": 0.8 - i * 0.1,
         "kod": f"REFERANS_{i}", "fixed": "Yama örneği", "diff": ""}
        for i in range(3)
    ]
    return SimpleNamespace(
        llm_model=VARSAYILAN_LLM,
        ara=Mock(return_value={"ornekler": ornekler}),
        gecerli_cwe_listesi=lambda _: ", ".join(CWE_AILE),
    )


class KanitTesti(unittest.TestCase):
    def Python_analizi(self, kod):
        return AnalizAraclari(None, kod, dil_ipucu="Python")

    def test_ast_ile_kod_araci_ayni_satiri_okur(self):
        for ayirac in ("\n", "\r\n", "\r"):
            with self.subTest(ayirac=repr(ayirac)):
                araclar = self.Python_analizi(ayirac.join(("x = 1\f", "print(x)", "")))
                cagri = araclar.cagrilari_incele()["cagrilar"][0]
                self.assertEqual(cagri["ilk"], 2)
                self.assertEqual(cagri["kod"], "2 | print(x)")
                self.assertEqual(araclar.kod_oku(baslangic=2, bitis=2)["kod"], cagri["kod"])
                self.assertEqual(araclar.sembol_ara("print")["eslesmeler"][0]["ilk"], 2)

    def test_ic_ice_eval_cagrisi_ast_ile_yakalanir(self):
        kod = "from flask import request\ndef hesap():\n    f = request.args.get('x')\n    return str(eval(f))\n"
        bulgular = self.Python_analizi(kod).cagrilari_incele()["dogrulanan_bulgular"]
        self.assertEqual(len(bulgular), 1)
        self.assertEqual(bulgular[0]["cwe"], "CWE-94")

    def test_cagrinin_kanit_yolunu_arac_belirler(self):
        kod = (
            "import subprocess\nfrom flask import request\ndef example():\n"
            "    value = request.args.get('value')\n"
            "    return subprocess.run(value, shell=True)\n"
        )
        araclar = self.Python_analizi(kod)
        bulgu = araclar.cagrilari_incele()["dogrulanan_bulgular"][0]
        rapor = _rapor({"durum": "bulgu", "bulgular": [{"id": bulgu["id"], "cwe": "CWE-78"}]}, araclar)
        self.assertIn("`Sohbet girdisi:4` → `Sohbet girdisi:5`", rapor)
        self.assertIn("**CWE:** CWE-78", rapor)
        self.assertNotIn("yüksek", rapor)
        self.assertEqual(len(CWE_AILE), 23)

    def test_uydurma_bulgu_ve_cwe_reddedilir(self):
        araclar = self.Python_analizi("eval(input())\n")
        araclar.cagrilari_incele()
        for secim in (
            {"id": "B999", "cwe": "CWE-94"},
            {"id": "B1", "cwe": "CWE-99999"},
            {"id": "B1", "cwe": "CWE-78"},
            {"id": "B1", "cwe": "CWE-94", "cagri_yolu": [99]},
        ):
            with self.subTest(secim=secim), self.assertRaises(ValueError):
                _rapor({"durum": "bulgu", "bulgular": [secim]}, araclar)
        araclar.kanitlar.clear()
        with self.assertRaises(ValueError):
            _rapor({"durum": "bulgu", "bulgular": [{"id": "B1", "cwe": "CWE-94"}]}, araclar)

    def test_guvenli_yapiya_bulgu_atanmaz(self):
        for kod in (
            "import subprocess\nsubprocess.run([input()], shell=False)\n",
            "def eval(x):\n    return x\neval(input())\n",
            "def f():\n    text = input()\n    text = '2'\n    return eval(text)\n",
        ):
            with self.subTest(kod=kod):
                araclar = self.Python_analizi(kod)
                self.assertEqual(araclar.cagrilari_incele()["dogrulanan_bulgular"], [])


class FlaskTesti(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with patch("rag_motoru.VulnRAG", return_value=SimpleNamespace(kod_docs=[])), redirect_stdout(StringIO()):
            from rag_servis import app

        cls.app = app

    def test_anahtar_model_ve_analiz_uclarinda_dogrulanir(self):
        with self.app.test_client() as istemci, patch.dict(os.environ, {"RAG_API_KEY": "test-key"}):
            for yol in ("/models", "/v1/models", "/chat/completions", "/v1/chat/completions"):
                yontem = istemci.get if yol.endswith("/models") else istemci.post
                self.assertEqual(yontem(yol).status_code, 401)
                self.assertEqual(yontem(yol, headers={"Authorization": "Bearer wrong"}).status_code, 401)
                self.assertEqual(istemci.options(yol).status_code, 204)
            self.assertEqual(istemci.get("/v1/models", headers={"Authorization": "Bearer test-key"}).status_code, 200)
            self.assertEqual(istemci.get("/").status_code, 200)
        with self.app.test_client() as istemci, patch.dict(os.environ, {"RAG_API_KEY": ""}):
            self.assertEqual(istemci.post("/v1/chat/completions").status_code, 503)

    def test_kod_yorumu_ve_gecmis_ajan_yolunda_kalir(self):
        kod = "```python\n# generate a concise title\nprint(1)\n```"
        istek = {"messages": [
            {"role": "user", "content": "Önceki soru"},
            {"role": "assistant", "content": "Önceki yanıt"},
            {"role": "user", "content": f"Çıktıya odaklan.\n{kod}"},
        ]}
        sonuc = {"adimlar": ["kod_oku"], "ornekler": []}
        with (
            self.app.test_client() as istemci,
            patch.dict(os.environ, {"RAG_API_KEY": "test-key"}),
            patch("rag_servis.analiz_et", return_value=("test report", sonuc)) as ajan,
        ):
            baslik = {"Authorization": "Bearer test-key"}
            yanit = istemci.post("/v1/chat/completions", json=istek, headers=baslik)
            self.assertEqual(yanit.status_code, 200)
            self.assertIn("test report", yanit.get_json()["choices"][0]["message"]["content"])
            self.assertEqual(ajan.call_args.args[1], istek["messages"][-1]["content"])
            self.assertEqual(ajan.call_args.kwargs["gecmis"], istek["messages"][:2])
            akis = istemci.post("/chat/completions", json={**istek, "stream": True}, headers=baslik)
            self.assertEqual(akis.mimetype, "text/event-stream")
            self.assertIn("data: [DONE]", akis.get_data(as_text=True))

    def test_yalnizca_webui_gorev_basligi_arka_plana_gider(self):
        from rag_servis import webui_arka_plan_gorevi_mi

        self.assertTrue(webui_arka_plan_gorevi_mi(
            "### Task:\nGenerate a concise title\n### Chat History:\n```python\nprint(1)\n```"
        ))
        self.assertFalse(webui_arka_plan_gorevi_mi("### Task: Generate a concise title\nprint(1)"))
        self.assertFalse(webui_arka_plan_gorevi_mi("### Task: Generate a concise title\nx = 1"))
        self.assertFalse(webui_arka_plan_gorevi_mi("print(1)\n# ### Task: Generate a concise title"))

    def test_cors_ve_varsayilan_loopback_host(self):
        import rag_servis

        self.assertEqual(rag_servis.HOST, "127.0.0.1")
        with self.app.test_client() as istemci, patch.dict(os.environ, {"RAG_API_KEY": "test-key", "RAG_ALLOWED_ORIGINS": ""}):
            ok_resp = istemci.get("/", headers={"Origin": "http://localhost:3000"})
            self.assertEqual(ok_resp.headers.get("Access-Control-Allow-Origin"), "http://localhost:3000")
            self.assertEqual(ok_resp.headers.get("Vary"), "Origin")

            bad_resp = istemci.get("/", headers={"Origin": "https://evil.example"})
            self.assertIsNone(bad_resp.headers.get("Access-Control-Allow-Origin"))

        with patch.dict(os.environ, {"RAG_ALLOWED_ORIGINS": "*, https://app.local"}):
            izinliler = rag_servis.izinli_originler()
            self.assertNotIn("*", izinliler)
            self.assertIn("https://app.local", izinliler)


class AjanBaglamTesti(unittest.TestCase):
    def test_gecersiz_cwe_ajan_tarafindan_yetersiz_sayilir(self):
        yanitlar = iter([
            {"arac": "cagrilari_incele", "argumanlar": {}},
            {"durum": "bulgu", "bulgular": [{"id": "B1", "cwe": "CWE-99999"}]},
        ])
        istemci = SimpleNamespace(chat=lambda **_: {"message": {"content": json.dumps(next(yanitlar))}})
        with patch("agent.yerel_ollama", return_value=istemci), patch("agent_araclari.yerel_ollama"):
            sonuc, iz = analiz_et(_sahte_rag(), "eval(input())", dil_ipucu="Python")
        self.assertIn("Kanıt yetersiz", sonuc)
        self.assertNotIn("CWE-99999", sonuc)
        self.assertEqual(iz["adimlar"], ["cagrilari_incele"])

    def test_talimat_ve_kod_ayri_tasinir(self):
        mesajlar = []

        def chat(**kwargs):
            mesajlar.append(list(kwargs["messages"]))
            yanit = next(yanitlar)
            return {"message": {"content": json.dumps(yanit)}}

        yanitlar = iter([
            {"arac": "kod_oku", "argumanlar": {}},
            {"durum": "kanit_yetersiz", "bulgular": []},
        ])
        gecmis = [{"role": "assistant", "content": "Önceki bağlam"}]
        with patch("agent.yerel_ollama", return_value=SimpleNamespace(chat=chat)), patch("agent_araclari.yerel_ollama"):
            analiz_et(_sahte_rag(),
                      "Yalnızca ilk fonksiyonu incele.\n```python\n# KOD_YORUMU\nprint(1)\n```",
                      gecmis=gecmis)
        hedef = json.loads(mesajlar[0][1]["content"])
        self.assertEqual(hedef["kullanici_talimati"], "Yalnızca ilk fonksiyonu incele.")
        self.assertEqual(hedef["sohbet_gecmisi"], gecmis)
        self.assertNotIn("KOD_YORUMU", mesajlar[0][1]["content"])
        veri = json.loads(mesajlar[1][-2]["content"])
        self.assertEqual(veri["arac_sonucu"], "kod_oku")
        self.assertIn("KOD_YORUMU", veri["veri"]["kod"])


class OllamaTesti(unittest.TestCase):
    def test_yerel_port_ve_http_zaman_asimi(self):
        sahte_ollama = SimpleNamespace(Client=lambda **kwargs: kwargs)
        with patch.dict(sys.modules, {"ollama": sahte_ollama}):
            for girdi, beklenen in (
                ("", "http://127.0.0.1:11434"),
                ("localhost:11500", "http://localhost:11500"),
                ("localhost", "http://localhost:11434"),
                ("http://[::1]:11500", "http://[::1]:11500"),
            ):
                with self.subTest(girdi=girdi), patch.dict(os.environ, {"OLLAMA_HOST": girdi}):
                    ayar = yerel_ollama(12)
                    self.assertEqual(ayar["host"], beklenen)
                    self.assertFalse(ayar["trust_env"])
                    self.assertFalse(ayar["follow_redirects"])
                    self.assertEqual(ayar["timeout"].read, 12)
                    self.assertEqual(ayar["timeout"].connect, 5)
            with patch.dict(os.environ, {"OLLAMA_HOST": "http://example.invalid:11434"}):
                with self.assertRaises(ValueError):
                    yerel_ollama(5)

    def test_sohbet_dondugunde_butce_bittiyse_arac_calistirilmaz(self):
        yanit = {"message": {"content": json.dumps({"arac": "kod_oku", "argumanlar": {}})}}
        with (
            patch("agent.time.monotonic", side_effect=[100, 101, 121, 121]),
            patch("agent.yerel_ollama", return_value=SimpleNamespace(chat=lambda **_: yanit)) as ollama,
            patch("agent.AnalizAraclari.baslangic_rag", return_value=[]),
        ):
            rapor, sonuc = analiz_et(_sahte_rag(), "print(1)", zaman_asimi=20)
        ollama.assert_called_once_with(19)
        self.assertIn("zaman aşımına", rapor)
        self.assertEqual(sonuc["adimlar"], [])

    def test_embedding_baslamadan_once_kalan_sure_hesaplanir(self):
        class Rag:
            def ara(self, kod, **kwargs):
                self.kod = kod
                return {"ornekler": []}

        rag = Rag()
        araclar = AnalizAraclari(rag, "print(1)")
        with (
            patch("agent_araclari.time.monotonic", return_value=110),
            patch("agent_araclari.yerel_ollama") as ollama,
        ):
            araclar.rag_ornek_ara(son_zaman=115)
            ollama.assert_called_once_with(5)
            self.assertEqual(rag.kod, "print(1)")
            with self.assertRaises(TimeoutError):
                araclar.rag_ornek_ara(son_zaman=109)
            ollama.assert_called_once()


class CokDilliRaporTesti(unittest.TestCase):
    def test_python_disi_ornekler_rag_ile_acik_adayi_olur(self):
        for dosya, dil, cwe, isaret in (
            ("sql_injection.php", "PHP", "CWE-89", "SELECT"),
            ("xss_dom.js", "JavaScript", "CWE-79", "innerHTML"),
            ("buffer_overflow.c", "C", "CWE-787", "memcpy"),
            ("path_traversal.java", "Java", "CWE-22", "new File"),
        ):
            with self.subTest(dosya=dosya):
                rag = _sahte_rag()
                yol = Path("ornek_kodlar") / dosya
                ilk_mesajlar = []

                def chat(**kwargs):
                    mesajlar = kwargs["messages"]
                    self.assertEqual(rag.ara.call_count, 1)
                    if not ilk_mesajlar:
                        ilk_mesajlar.extend(mesajlar)
                        hedef = json.loads(mesajlar[1]["content"])
                        self.assertEqual(hedef["dil"], dil)
                        self.assertEqual(len(hedef["rag_referanslari"]), 3)
                        self.assertIn(cwe, hedef["cwe_referansi"])
                        karar = {"arac": "kod_oku", "argumanlar": {}}
                    else:
                        gozlem = json.loads(mesajlar[-2]["content"])["veri"]
                        satir = next(s for s in gozlem["kod"].split("\n") if isaret in s)
                        no, _, alinti = satir.partition(" | ")
                        karar = {
                            "durum": "aday",
                            "adaylar": [{"cwe": cwe, "gerekce": "Bu kaynak satırı güvenlik incelemesi gerektiriyor.",
                                         "kanit": [{"id": gozlem["id"], "satir": int(no), "alinti": alinti}],
                                         "fixed_code": "/* Önerilen yama */"}],
                        }
                    return {"message": {"content": json.dumps(karar, ensure_ascii=False)}}

                with patch("agent.yerel_ollama", return_value=SimpleNamespace(chat=chat)), patch("agent_araclari.yerel_ollama"):
                    rapor, iz = analiz_et(rag, dosya_adi=str(yol))
                self.assertIn("Modelin tespit ettiği açık adayları", rapor)
                self.assertNotIn("Araçla doğrulanan bulgular", rapor)
                self.assertIn(f"**CWE:** {cwe}", rapor)
                self.assertIn("**Fixed Code (test edilmedi):**", rapor)
                self.assertEqual(iz["adimlar"], ["kod_oku"])
                self.assertEqual(rag.ara.call_args.kwargs["top_k"], 3)

    def test_uydurma_alinti_satir_veya_dile_aykiri_cwe_reddedilir(self):
        araclar = AnalizAraclari(None, "const value = 1;\n", dil_ipucu="JavaScript")
        gozlem = araclar.kod_oku()
        kanit = {"id": gozlem["id"], "satir": 1, "alinti": "const value = 1;"}
        for cwe, alinti in (
            ("CWE-79", {**kanit, "alinti": "uydurma kaynak"}),
            ("CWE-79", {**kanit, "satir": 2}),
            ("CWE-79", {**kanit, "id": "K99"}),
            ("CWE-99999", kanit),
            ("CWE-787", kanit),
        ):
            with self.subTest(cwe=cwe, kanit=alinti), self.assertRaises(ValueError):
                _rapor({"durum": "aday", "adaylar": [
                    {"cwe": cwe, "gerekce": "Şüphe", "kanit": [alinti]},
                ]}, araclar)

    def test_bulgu_yok_sadece_okunan_hedef_icin_kabul_edilir(self):
        araclar = AnalizAraclari(None, "const value = 1;", dil_ipucu="JavaScript")
        karar = {"durum": "bulgu_yok", "bulgular": [], "adaylar": []}
        self.assertIn("Kanıt yetersiz", _rapor(karar, araclar))
        araclar.kod_oku()
        self.assertIn("İncelenen kapsamda bulgu yok", _rapor(karar, araclar))

    def test_arac_bulgusu_ve_model_adayi_ayri_gosterilir(self):
        araclar = AnalizAraclari(None, "eval(input())\nprint('example')", dil_ipucu="Python")
        bulgu = araclar.cagrilari_incele()["dogrulanan_bulgular"][0]
        gozlem = araclar.kod_oku(baslangic=2, bitis=2)
        rapor = _rapor({
            "durum": "bulgu",
            "bulgular": [{"id": bulgu["id"], "cwe": "CWE-94", "fixed_code": "print(input())"}],
            "adaylar": [{"cwe": "CWE-200", "gerekce": "Çıktı bağlamı incelenmeli.",
                         "kanit": [{"id": gozlem["id"], "satir": 2, "alinti": "print('example')"}]}],
        }, araclar)
        self.assertIn("Araçla doğrulanan bulgular", rapor)
        self.assertIn("Modelin tespit ettiği açık adayları", rapor)
        self.assertIn("**Fixed Code (test edilmedi):**", rapor)

    def test_baslangic_arama_ayni_arac_sorgusunda_tekrarlanmaz(self):
        rag = _sahte_rag()
        araclar = AnalizAraclari(rag, "print(1)\n", dil_ipucu="Python")
        with patch("agent_araclari.yerel_ollama"), patch("agent_araclari.time.monotonic", return_value=100):
            ilk = araclar.baslangic_rag(115)
            sonuc = araclar.rag_ornek_ara(son_zaman=115)
        self.assertEqual(ilk, sonuc["referanslar"])
        rag.ara.assert_called_once()

    def test_model_sonraki_araci_secer_ve_dort_tur_sinirinda_kalir(self):
        rag = _sahte_rag()
        adimlar = []

        def chat(**kwargs):
            mesajlar = kwargs["messages"]
            if adimlar:
                veri = json.loads(mesajlar[-2]["content"])
                self.assertEqual(veri["arac_sonucu"], adimlar[-1])
            if not adimlar:
                arac, argumanlar = "sembol_ara", {"sembol": "value"}
            elif "eslesmeler" in veri["veri"]:
                arac, argumanlar = "kod_oku", {"baslangic": veri["veri"]["eslesmeler"][0]["ilk"]}
            else:
                arac, argumanlar = "rag_ornek_ara", {}
            adimlar.append(arac)
            return {"message": {"content": json.dumps({"arac": arac, "argumanlar": argumanlar})}}

        with patch("agent.yerel_ollama", return_value=SimpleNamespace(chat=chat)), patch("agent_araclari.yerel_ollama"):
            rapor, iz = analiz_et(rag, "const value = 1;", dil_ipucu="JavaScript")
        self.assertEqual(len(adimlar), 4)
        self.assertEqual(iz["adimlar"], ["sembol_ara", "kod_oku", "rag_ornek_ara"])
        self.assertIn("Kanıt yetersiz", rapor)
        rag.ara.assert_called_once()


class YeniDuzeltmeTesti(unittest.TestCase):
    def test_sohbet_uydurma_dosya_adini_esler_ve_path_traversal_reddedilir(self):
        araclar = AnalizAraclari(None, "print('merhaba')\n", dil_ipucu="Python")
        gozlem = araclar.kod_oku(dosya="app.py")
        self.assertEqual(gozlem["dosya"], "Sohbet girdisi")
        self.assertIn("print('merhaba')", gozlem["kod"])
        for kotu in ("../secret.py", "alt/app.py", r"C:\app.py"):
            with self.subTest(kotu=kotu), self.assertRaises(ValueError):
                araclar.kod_oku(dosya=kotu)

    def test_cok_satirli_ve_onekli_alinti_dogrulanir(self):
        araclar = AnalizAraclari(None, "a = 1\nb = 2\nc = 3\n", dil_ipucu="Python")
        gozlem = araclar.kod_oku(baslangic=1, bitis=3)
        rapor = _rapor({
            "durum": "aday",
            "adaylar": [{
                "cwe": "CWE-200",
                "gerekce": "Multi-line quote check.",
                "kanit": [{"id": gozlem["id"], "satir": 1, "alinti": "1 | a = 1\n2 | b = 2"}],
            }],
        }, araclar)
        self.assertIn("`Sohbet girdisi:1-2`", rapor)
        with self.assertRaises(ValueError):
            _rapor({
                "durum": "aday",
                "adaylar": [{
                    "cwe": "CWE-200",
                    "gerekce": "Mismatch line.",
                    "kanit": [{"id": gozlem["id"], "satir": 2, "alinti": "b = 2\nc = 999"}],
                }],
            }, araclar)

    def test_karar_normalizasyonu_b_ve_k_kimliklerini_ayirir(self):
        araclar = AnalizAraclari(None, "eval(input())\nprint(1)\n", dil_ipucu="Python")
        bulgu = araclar.cagrilari_incele()["dogrulanan_bulgular"][0]
        gozlem = araclar.kod_oku(baslangic=2, bitis=2)
        duzenli = _karari_duzelt({
            "durum": "aday",
            "bulgular": [{"id": bulgu["id"], "cwe": "CWE-94"}],
            "adaylar": [{"cwe": "CWE-200", "gerekce": "Check.", "kanit": [{"id": gozlem["id"], "satir": 2, "alinti": "print(1)"}]}],
        }, araclar)
        self.assertEqual(duzenli["durum"], "bulgu")
        rapor = _rapor(duzenli, araclar)
        self.assertIn("Araçla doğrulanan bulgular", rapor)

        k_temiz = _karari_duzelt({
            "durum": "aday",
            "bulgular": [{"id": gozlem["id"], "satir": 2, "alinti": "print(1)"}],
            "adaylar": [{"cwe": "CWE-200", "gerekce": "Check.", "kanit": [{"id": gozlem["id"], "satir": 2, "alinti": "print(1)"}]}],
        }, araclar)
        self.assertEqual(k_temiz["bulgular"], [])
        self.assertIn("Modelin tespit ettiği açık adayları", _rapor(k_temiz, araclar))

    def test_ollama_secenekleri_gpu_ve_cpu_ayari(self):
        with patch.dict(os.environ, {}, clear=True):
            ayar = ollama_secenekleri(num_ctx=8192, temperature=0)
            self.assertNotIn("num_gpu", ayar)
            self.assertEqual(ayar["num_ctx"], 8192)
        with patch.dict(os.environ, {"OLLAMA_NUM_GPU": "0"}):
            ayar_cpu = ollama_secenekleri(num_ctx=8192, temperature=0)
            self.assertEqual(ayar_cpu["num_gpu"], 0)

    def test_bulgulardaki_aday_ve_duz_satir_tasinir_gecersiz_b_korunur(self):
        araclar = AnalizAraclari(None, "eval(input())\nsql = 'x'\n", dil_ipucu="Python")
        gozlem = araclar.kod_oku(baslangic=1, bitis=2)
        duzenli = _karari_duzelt({
            "durum": "aday",
            "bulgular": [
                {"cwe": "CWE-89", "gerekce": "Raw query.", "kanit": [{"id": gozlem["id"], "satir": 2, "alinti": "sql = 'x'"}]},
                {"cwe": "CWE-200", "satir": 1, "alinti": "eval(input())"},
            ],
            "adaylar": [],
        }, araclar)
        self.assertEqual(duzenli["bulgular"], [])
        self.assertEqual(len(duzenli["adaylar"]), 2)
        rapor = _rapor(duzenli, araclar)
        self.assertIn("Modelin tespit ettiği açık adayları", rapor)

        # Gecersiz B* bulgusu (orn. B1 + yanlis CWE) dokunulmadan reddedilmeli
        gecersiz_b = _karari_duzelt({
            "durum": "bulgu",
            "bulgular": [{"id": "B1", "cwe": "CWE-99999"}],
            "adaylar": [],
        }, araclar)
        with self.assertRaises(ValueError):
            _rapor(gecersiz_b, araclar)

    def test_yama_satir_numarasi_oneklerini_temizler(self):
        satirlar = []
        _yama(satirlar, "1 | import sqlite3\n2 | print('ok')")
        metin = "\n".join(satirlar)
        self.assertIn("import sqlite3\nprint('ok')", metin)
        self.assertNotIn("1 | ", metin)

    def test_alinti_satir_hizalar_ve_ust_duzey_yamayi_tasir(self):
        araclar = AnalizAraclari(None, "int a = 1;\nmemcpy(buf, src, n);\nprintf(\"%s\", buf);\n", dil_ipucu="C")
        gozlem = araclar.kod_oku(baslangic=1, bitis=3)
        duzenli = _karari_duzelt({
            "durum": "aday",
            "bulgular": [],
            "adaylar": [{
                "cwe": "CWE-787",
                "gerekce": "Unbounded memcpy.",
                "kanit": [{"id": gozlem["id"], "satir": 3, "alinti": "memcpy(buf, src, n);"}],
            }],
            "fixed_code": "if (n < sizeof(buf)) memcpy(buf, src, n);",
        }, araclar)
        self.assertEqual(duzenli["adaylar"][0]["kanit"][0]["satir"], 2)
        rapor = _rapor(duzenli, araclar)
        self.assertIn("`Sohbet girdisi:2`", rapor)
        self.assertIn("**Fixed Code (test edilmedi):**", rapor)

        # Uydurma alinti yine reddedilmeli
        sahte = _karari_duzelt({
            "durum": "aday",
            "bulgular": [],
            "adaylar": [{
                "cwe": "CWE-787",
                "gerekce": "Fake quote.",
                "kanit": [{"id": gozlem["id"], "satir": 2, "alinti": "uydurma_satir();"}],
            }],
        }, araclar)
        with self.assertRaises(ValueError):
            _rapor(sahte, araclar)

    def test_ajan_basarisizsa_on_analiz_raporu_doner(self):
        rag = _sahte_rag()
        rag.analiz_et = Mock(return_value=(
            "**Explanation**: Raw query.\n**Status**: Vulnerable\n**CWE**: CWE-89, CWE-79\n"
            "**Fixed Code**:\n```php\n$stmt = $db->prepare('SELECT 1');\n```", {}))
        yanitlar = iter([{"arac": "kod_oku", "argumanlar": {}}, {"durum": "bulgu_yok", "bulgular": [], "adaylar": []}])
        istemci = SimpleNamespace(chat=lambda **_: {"message": {"content": json.dumps(next(yanitlar))}})
        with patch("agent.yerel_ollama", return_value=istemci), patch("agent_araclari.yerel_ollama"):
            rapor, _ = analiz_et(rag, "<?php $q = 'x'; ?>", dil_ipucu="PHP")
        self.assertIn("İncelenmesi gereken açık adayı var", rapor)
        self.assertIn("**CWE:** CWE-89", rapor)
        self.assertIn("RAG + LLM", rapor)
        rag.ara.assert_called_once()

        # Ajan dogrudan gecerli aday uretirse yedek hic cagrilmaz
        rag2 = _sahte_rag()
        rag2.analiz_et = Mock()
        yanitlar2 = iter([
            {"arac": "kod_oku", "argumanlar": {}},
            {"durum": "aday", "bulgular": [], "adaylar": [{
                "cwe": "CWE-89", "gerekce": "Direct SQL.",
                "kanit": [{"id": "K1", "satir": 1, "alinti": "<?php $q = 'x'; ?>"}],
            }]},
        ])
        istemci2 = SimpleNamespace(chat=lambda **_: {"message": {"content": json.dumps(next(yanitlar2))}})
        with patch("agent.yerel_ollama", return_value=istemci2), patch("agent_araclari.yerel_ollama"):
            rapor2, _ = analiz_et(rag2, "<?php $q = 'x'; ?>", dil_ipucu="PHP")
        self.assertIn("Modelin tespit ettiği açık adayları", rapor2)
        rag2.analiz_et.assert_not_called()
        rag2.ara.assert_called_once()

        rag.analiz_et = Mock(return_value=("**Explanation**: Parameterized.\n**Status**: Safe\n**CWE**: None", {}))
        yanitlar = iter([{"arac": "kod_oku", "argumanlar": {}}, {"durum": "bulgu_yok", "bulgular": [], "adaylar": []}])
        with patch("agent.yerel_ollama", return_value=istemci), patch("agent_araclari.yerel_ollama"):
            rapor, _ = analiz_et(rag, "<?php $q = 'x'; ?>", dil_ipucu="PHP")
        self.assertIn("İncelenen kapsamda bulgu yok", rapor)

    def test_guvenli_yapi_filtresi_dogru_ayirir(self):
        # Guvenli yapilar -> True
        sql_guvenli = 'cur.execute("SELECT * FROM u WHERE id = ?", (uid,))\n'
        self.assertTrue(guvenli_yapi_mi("CWE-89", "Python", sql_guvenli, 1))
        sub_guvenli = 'import subprocess\nsubprocess.run(["ping", "-n", "1", host], shell=False)\n'
        self.assertTrue(guvenli_yapi_mi("CWE-78", "Python", sub_guvenli, 2))
        js_guvenli = 'el.textContent = "Merhaba " + ad;\n'
        self.assertTrue(guvenli_yapi_mi("CWE-79", "JavaScript", js_guvenli, 1))
        yol_guvenli = (
            'import os\nBASE = os.path.realpath("/data")\n'
            'def oku(ad):\n    p = os.path.realpath(os.path.join(BASE, ad))\n'
            '    if not p.startswith(BASE + os.sep):\n        raise ValueError("yasak")\n'
            '    return open(p).read()\n'
        )
        self.assertTrue(guvenli_yapi_mi("CWE-22", "Python", yol_guvenli))
        # Yol kanoniklestirme yalnizca CWE-22'yi onler; kimlik dogrulama/yetkilendirme (CWE-287/863) kanitlamaz!
        self.assertFalse(guvenli_yapi_mi("CWE-863", "Python", yol_guvenli))
        self.assertFalse(guvenli_yapi_mi("CWE-287", "Python", yol_guvenli))

        # Zafiyetli yapilar -> False (asla guvenli sayilmamali)
        self.assertFalse(guvenli_yapi_mi("CWE-22", "Python", 'import os\ndef oku(ad): return open(os.path.join("/data", ad)).read()\n'))
        self.assertFalse(guvenli_yapi_mi("CWE-863", "Python", yol_guvenli.replace("def oku(ad):", "def oku(ad, current_user):")))
        self.assertFalse(guvenli_yapi_mi("CWE-89", "Python", 'cur.execute(f"SELECT * FROM u WHERE id = {uid}")\n', 1))
        self.assertFalse(guvenli_yapi_mi("CWE-89", "Python", 'cur.execute("SELECT * FROM u WHERE id = " + uid)\n', 1))
        self.assertFalse(guvenli_yapi_mi("CWE-78", "Python", 'import subprocess\nsubprocess.run(["sh", "-c", host], shell=False)\n', 2))
        self.assertFalse(guvenli_yapi_mi("CWE-78", "Python", 'import subprocess\nsubprocess.run([input()], shell=False)\n', 2))
        self.assertFalse(guvenli_yapi_mi("CWE-78", "Python", 'import subprocess\nsubprocess.run(f"ping {host}", shell=True)\n', 2))
        self.assertFalse(guvenli_yapi_mi("CWE-79", "JavaScript", 'el.innerHTML = "<b>" + ad + "</b>";\n', 1))
        self.assertFalse(guvenli_yapi_mi("CWE-79", "JavaScript", 'el.textContent = ad;\ndiv.innerHTML = ad;\n', 1))

    def test_guvenli_satir_yanlis_pozitifi_ve_ayni_yama_yedegi_engellenir(self):
        # 1) Ajan parametreli SQL satirina CWE-89 verirse reddedilir ve bir sonraki turda bulgu_yok doner
        kod_sql = 'cur.execute("SELECT id FROM u WHERE id = ?", (uid,))\n'
        yanitlar = iter([
            {"arac": "kod_oku", "argumanlar": {}},
            {"durum": "aday", "bulgular": [], "adaylar": [{
                "cwe": "CWE-89", "gerekce": "SQLi.",
                "kanit": [{"id": "K1", "satir": 1, "alinti": kod_sql.strip()}],
            }]},
            {"durum": "bulgu_yok", "bulgular": [], "adaylar": []},
        ])
        istemci = SimpleNamespace(chat=lambda **_: {"message": {"content": json.dumps(next(yanitlar))}})
        with patch("agent.yerel_ollama", return_value=istemci), patch("agent_araclari.yerel_ollama"):
            rapor, _ = analiz_et(_sahte_rag(), kod_sql, dil_ipucu="Python")
        self.assertIn("İncelenen kapsamda bulgu yok", rapor)

        # 2) Yedek RAG+LLM kodu hic degistirmeden ayni kodu Fixed Code olarak donerse ajan bulgu_yok kararini bozamaz
        kod_safe = "def f(x):\n    return int(x) + 1\n"
        rag = _sahte_rag()
        rag.analiz_et = Mock(return_value=(
            "**Explanation**: Looks risky.\n**Status**: Vulnerable\n**CWE**: CWE-20\n"
            f"**Fixed Code**:\n```python\n{kod_safe}```",
            {},
        ))
        yanitlar2 = iter([
            {"arac": "kod_oku", "argumanlar": {}},
            {"durum": "bulgu_yok", "bulgular": [], "adaylar": []},
        ])
        istemci2 = SimpleNamespace(chat=lambda **_: {"message": {"content": json.dumps(next(yanitlar2))}})
        with patch("agent.yerel_ollama", return_value=istemci2), patch("agent_araclari.yerel_ollama"):
            rapor2, _ = analiz_et(rag, kod_safe, dil_ipucu="Python")
        self.assertIn("İncelenen kapsamda bulgu yok", rapor2)

    def test_rag_ayni_dil_onceligi_ham_skoru_bozmadan_siralar(self):
        import numpy as np
        from rag_motoru import VulnRAG

        rag = VulnRAG.__new__(VulnRAG)
        rag.vektorler = np.array([
            [0.92, 0.3919],
            [0.91, 0.4146],
            [0.88, 0.4750],
        ], dtype=np.float32)
        rag.kod_docs = ["py1", "py2", "php1"]
        rag.kod_meta = [
            {"cve": "CVE-PY1", "lang": "Python", "cwes": "CWE-89", "cwe_names": "CWE-89", "fixed": "", "diff": ""},
            {"cve": "CVE-PY2", "lang": "Python", "cwes": "CWE-89", "cwe_names": "CWE-89", "fixed": "", "diff": ""},
            {"cve": "CVE-PHP", "lang": "PHP", "cwes": "CWE-89", "cwe_names": "CWE-89", "fixed": "", "diff": ""},
        ]
        rag.kod_diller = np.array(["Python", "Python", "PHP"])
        rag.embed_kod = lambda kod, dil="", *, istemci=None: np.array([1.0, 0.0], dtype=np.float32)

        sonuc = rag.ara("<?php $x = 1; ?>", dil="PHP", top_k=2, min_ayni_dil=1)
        self.assertEqual([o["lang"] for o in sonuc["ornekler"]], ["Python", "PHP"])
        self.assertAlmostEqual(sonuc["ornekler"][1]["skor"], 0.88, places=2)

    def test_alternatif_cweler_ve_rapor_ozetle_top3_cikarir(self):
        from degerlendir_ajan import rapor_ozetle

        araclar = AnalizAraclari(None, "<?php $q = $_GET['x']; ?>\n", dil_ipucu="PHP")
        araclar.baslangic_sonuc = {"knn_cwe": ["CWE-89", "CWE-79", "CWE-200"], "ornekler": []}
        gozlem = araclar.kod_oku(baslangic=1, bitis=1)
        rapor = _rapor({
            "durum": "aday",
            "bulgular": [],
            "adaylar": [{
                "cwe": "CWE-89",
                "alternatif_cweler": ["CWE-787", "CWE-79"],  # CWE-787 PHP'de elenmeli, CWE-200 RAG'dan tamamlanmali
                "gerekce": "Unsanitized GET input.",
                "kanit": [{"id": gozlem["id"], "satir": 1, "alinti": "<?php $q = $_GET['x']; ?>"}],
            }],
        }, araclar)
        self.assertIn("**Alternatif CWE'ler:** CWE-79, CWE-200", rapor)
        durum, cweler = rapor_ozetle(rapor)
        self.assertEqual(durum, "aday_ajan")
        self.assertEqual(cweler, ["CWE-89", "CWE-79", "CWE-200"])

    def test_rag_oz_denetim_farkli_cwe_icin_tek_tur_dogrular(self):
        rag = _sahte_rag()
        rag.ara.return_value = {
            "ornekler": [
                {"cve": "MITRE-0030", "lang": "Java", "cwes": ["CWE-22"], "cwe_names": "CWE-22 (Path Traversal)",
                 "skor": 0.85, "kod": "new File(base + p)", "fixed": "", "diff": ""},
            ],
            "knn_cwe": ["CWE-22", "CWE-287"],
        }
        mesaj_kayit = []

        def chat(**kwargs):
            mesaj_kayit.append(list(kwargs["messages"]))
            return {"message": {"content": json.dumps(next(yanitlar))}}

        yanitlar = iter([
            {"arac": "kod_oku", "argumanlar": {}},
            {"durum": "aday", "bulgular": [], "adaylar": [{
                "cwe": "CWE-287", "gerekce": "Auth guess.",
                "kanit": [{"id": "K1", "satir": 1, "alinti": "File f = new File(base + path);"}],
            }]},
            {"durum": "aday", "bulgular": [], "adaylar": [{
                "cwe": "CWE-22", "alternatif_cweler": ["CWE-287"], "gerekce": "Path traversal confirmed.",
                "kanit": [{"id": "K1", "satir": 1, "alinti": "File f = new File(base + path);"}],
            }]},
        ])
        with patch("agent.yerel_ollama", return_value=SimpleNamespace(chat=chat)), patch("agent_araclari.yerel_ollama"):
            rapor, _ = analiz_et(rag, "File f = new File(base + path);\n", dil_ipucu="Java")
        self.assertEqual(len(mesaj_kayit), 3)
        self.assertIn("oz_denetim", mesaj_kayit[2][-2]["content"])
        self.assertIn("**CWE:** CWE-22", rapor)
        self.assertIn("**Alternatif CWE'ler:** CWE-287", rapor)

    def test_ast_olmayan_b1_kanitliysa_adaya_tasinir(self):
        araclar = AnalizAraclari(None, "exec(cmd)\n", dil_ipucu="JavaScript")
        gozlem = araclar.kod_oku(baslangic=1, bitis=1)
        duzenli = _karari_duzelt({
            "durum": "bulgu",
            "bulgular": [{
                "id": "B1",
                "cwe": "CWE-78",
                "kanit": [{"id": gozlem["id"], "satir": 1, "alinti": "exec(cmd)"}],
            }],
            "adaylar": [],
        }, araclar)
        self.assertEqual(duzenli["durum"], "aday")
        self.assertEqual(duzenli["bulgular"], [])
        self.assertEqual(len(duzenli["adaylar"]), 1)
        rapor = _rapor(duzenli, araclar)
        self.assertIn("**CWE:** CWE-78", rapor)

    def test_kod_okumadan_kanit_yetersiz_reddedilir(self):
        yanitlar = iter([
            {"durum": "kanit_yetersiz", "bulgular": [], "adaylar": []},
            {"arac": "kod_oku", "argumanlar": {}},
            {"durum": "aday", "bulgular": [], "adaylar": [{
                "cwe": "CWE-78", "gerekce": "Unsanitized shell command.",
                "kanit": [{"id": "K1", "satir": 1, "alinti": "exec(cmd)"}],
            }]},
        ])
        istemci = SimpleNamespace(chat=lambda **_: {"message": {"content": json.dumps(next(yanitlar))}})
        with patch("agent.yerel_ollama", return_value=istemci), patch("agent_araclari.yerel_ollama"):
            rapor, sonuc = analiz_et(_sahte_rag(), "exec(cmd)\n", dil_ipucu="JavaScript")
        self.assertEqual(sonuc["adimlar"], ["kod_oku"])
        self.assertIn("**CWE:** CWE-78", rapor)

    def test_ust_duzey_kanit_adaya_tasinir_ve_dogrulanir(self):
        araclar = AnalizAraclari(None, "var p = Marshal.AllocHGlobal(size);\n", dil_ipucu="C#")
        gozlem = araclar.kod_oku(baslangic=1, bitis=1)
        duzenli = _karari_duzelt({
            "durum": "aday",
            "bulgular": [],
            "adaylar": [{"cwe": "CWE-502", "gerekce": "Unchecked unmanaged allocation size."}],
            "kanit": [{"id": gozlem["id"], "satir": 1, "alinti": "var p = Marshal.AllocHGlobal(size);"}],
        }, araclar)
        rapor = _rapor(duzenli, araclar)
        self.assertIn("**CWE:** CWE-502", rapor)
        self.assertIn("**Kaynak kanıtı:**", rapor)

    def test_rrf_cwe_birlestir_siralar_ve_dile_gore_filtreler(self):
        from agent import _rrf_cwe_birlestir

        sonuc = _rrf_cwe_birlestir(
            "Python",
            ["CWE-787", "CWE-22", "CWE-200"],
            ["CWE-22", "CWE-78"],
            ["CWE-22", "CWE-89"],
        )
        self.assertEqual(sonuc[0], "CWE-22")
        self.assertNotIn("CWE-787", sonuc)
        self.assertEqual(len(sonuc), 3)

    def test_python_ast_bulgusu_adaydan_dogrulanmis_bulguya_yukseltilir(self):
        kod = (
            "import subprocess\nfrom flask import request\n"
            "def ping():\n    host = request.args.get('h')\n"
            "    return subprocess.run(f'ping {host}', shell=True)\n"
        )
        yanitlar = iter([
            {"arac": "kod_oku", "argumanlar": {}},
            {"durum": "aday", "bulgular": [], "adaylar": [{
                "cwe": "CWE-78", "gerekce": "Shell injection.",
                "kanit": [{"id": "K1", "satir": 5, "alinti": "    return subprocess.run(f'ping {host}', shell=True)"}],
                "fixed_code": "subprocess.run(['ping', host], shell=False)",
            }]},
        ])
        istemci = SimpleNamespace(chat=lambda **_: {"message": {"content": json.dumps(next(yanitlar))}})
        with patch("agent.yerel_ollama", return_value=istemci), patch("agent_araclari.yerel_ollama"):
            rapor, iz = analiz_et(_sahte_rag(), kod, dil_ipucu="Python")
        self.assertIn("Araçla doğrulanmış bulgu var", rapor)
        self.assertIn("`Sohbet girdisi:4` → `Sohbet girdisi:5`", rapor)
        self.assertIn("**CWE:** CWE-78", rapor)
        self.assertIn("cagrilari_incele", iz["adimlar"])

    def test_hibrit_tfidf_ve_knn_oylamasi_dogru_calisir(self):
        import numpy as np
        from rag_motoru import VulnRAG

        rag = VulnRAG.__new__(VulnRAG)
        rag.vektorler = np.array([
            [0.80, 0.60],
            [0.79, 0.61],
            [0.78, 0.62],
            [0.77, 0.63],
        ], dtype=np.float32)
        rag.kod_docs = [
            "echo html_output_plain",
            "mysqli_query($conn, $sql); SELECT * FROM users WHERE id = $x",
            "mysqli_query($conn, $q); SELECT name FROM accounts WHERE name = $u",
            "unserialize($_COOKIE['c'])",
        ]
        rag.kod_meta = [
            {"cve": "CVE-1", "lang": "PHP", "cwes": "CWE-79", "cwe_names": "CWE-79", "fixed": "", "diff": ""},
            {"cve": "CVE-2", "lang": "PHP", "cwes": "CWE-89", "cwe_names": "CWE-89", "fixed": "", "diff": ""},
            {"cve": "CVE-3", "lang": "PHP", "cwes": "CWE-89", "cwe_names": "CWE-89", "fixed": "", "diff": ""},
            {"cve": "CVE-4", "lang": "PHP", "cwes": "CWE-502", "cwe_names": "CWE-502", "fixed": "", "diff": ""},
        ]
        rag.kod_diller = np.array(["PHP", "PHP", "PHP", "PHP"])
        rag.hybrid_w = 0.35
        rag.knn_k = 4
        rag._tfidf_kur()
        rag.embed_kod = lambda kod, dil="", *, istemci=None: np.array([1.0, 0.0], dtype=np.float32)

        sonuc = rag.ara("mysqli_query($conn, 'SELECT * FROM users WHERE id = ' . $id)", dil="PHP", top_k=2)
        self.assertEqual(len(sonuc["ornekler"]), 2)
        self.assertEqual(sonuc["knn_cwe"][0], "CWE-89")

    def test_qwen3_sorgu_oneki_kosullu_eklenir(self):
        from rag_motoru import QWEN3_SORGU_ONEK, VulnRAG

        yakalanan = []
        sahte_istemci = SimpleNamespace(
            embed=lambda **kw: (yakalanan.append(kw["input"]), {"embeddings": [[1.0, 0.0]]})[1]
        )
        rag = VulnRAG.__new__(VulnRAG)
        rag.emb_model = "qwen3-emb-06b"
        rag.use_instr = True
        rag.embed_kod("print(1)", "Python", istemci=sahte_istemci)
        self.assertTrue(yakalanan[-1].startswith(QWEN3_SORGU_ONEK))

        rag.use_instr = False
        rag.embed_kod("print(1)", "Python", istemci=sahte_istemci)
        self.assertFalse(yakalanan[-1].startswith(QWEN3_SORGU_ONEK))

    def test_rich_bm25_ve_ters_sinif_frekansi_kalibrasyonu(self):
        from collections import Counter
        import numpy as np
        from rag_motoru import VulnRAG, _kod_belirtecleri

        toks = _kod_belirtecleri("cursor.executeQuery(getUser_input)", "Java")
        self.assertIn("cursor.executequery", toks)
        self.assertIn("execute", toks)
        self.assertIn("query", toks)
        self.assertIn("__lang_java__", toks)

        rag = VulnRAG.__new__(VulnRAG)
        rag.vektorler = np.array([[0.85, 0.526], [0.85, 0.526], [0.85, 0.526]], dtype=np.float32)
        rag.kod_docs = ["doc1", "doc2", "doc3"]
        rag.kod_meta = [
            {"cve": "CVE-A", "lang": "Python", "cwes": "CWE-79", "cwe_names": "CWE-79", "fixed": "", "diff": ""},
            {"cve": "CVE-B", "lang": "Python", "cwes": "CWE-918", "cwe_names": "CWE-918", "fixed": "", "diff": ""},
            {"cve": "CVE-C", "lang": "Python", "cwes": "CWE-79", "cwe_names": "CWE-79", "fixed": "", "diff": ""},
        ]
        rag.kod_diller = np.array(["Python", "Python", "Python"])
        rag.hybrid_w = 0.0
        rag.knn_k = 3
        rag.prior_pow = 0.45
        rag.cwe_sayim = Counter({"CWE-79": 1800, "CWE-918": 50})
        rag.embed_kod = lambda kod, dil="", *, istemci=None: np.array([1.0, 0.0], dtype=np.float32)

        sonuc = rag.ara("requests.get(url)", dil="Python", top_k=2)
        self.assertEqual(sonuc["knn_cwe"][0], "CWE-918")
        self.assertIn("CWE-918", sonuc["cwe_ornek"])

    def test_mitre_cwe_hakemi_celiskide_devreye_girer(self):
        import time
        from agent import _on_siniflandir, _rrf_cwe_birlestir

        # 4-sinyalli RRF hakem oyu ile esitligi bozabilmeli
        rrf = _rrf_cwe_birlestir("C", ["CWE-125"], ["CWE-787"], ["CWE-787"], ["CWE-787", "CWE-125"])
        self.assertEqual(rrf[0], "CWE-787")

        rag = _sahte_rag()
        rag.analiz_promptu = Mock(return_value="RAG_PROMPT")
        rag.rag_olmadan_prompt = Mock(return_value="NORAG_PROMPT")
        rag.hakem_promptu = Mock(return_value="HAKEM_PROMPT")
        araclar = AnalizAraclari(rag, "void f(char *s){ char b[4]; strcpy(b, s); }\n", dil_ipucu="C")
        araclar.baslangic_sonuc = {"knn_cwe": ["CWE-787", "CWE-125"], "ornekler": [], "cwe_ornek": {}}

        yanitlar = iter([
            "**Explanation**: Bounds issue.\n**Status**: Vulnerable\n**CWE**: CWE-125, CWE-787\n**Fixed Code**:\n```c\nstrncpy(b, s, 3);\n```",
            "**Explanation**: Buffer write overflow.\n**Status**: Vulnerable\n**CWE**: CWE-787, CWE-125",
            "**Explanation**: strcpy writes past buffer end -> CWE-787.\n**CWE**: CWE-787, CWE-125",
        ])
        istemci = SimpleNamespace(chat=lambda **_: {"message": {"content": next(yanitlar)}})
        with patch("agent.yerel_ollama", return_value=istemci):
            on = _on_siniflandir(rag, araclar, 600, time.monotonic() + 60)
        rag.hakem_promptu.assert_called_once()
        self.assertEqual(on["durum"], "Vulnerable")
        self.assertEqual(on["cwe"][0], "CWE-787")

    def test_hakem_promptu_mitre_tanimi_ve_fix_diff_icerir(self):
        from rag_motoru import VulnRAG

        rag = VulnRAG.__new__(VulnRAG)
        rag.cwe_isim = {"CWE-787": "Out-of-bounds Write", "CWE-125": "Out-of-bounds Read"}
        rag.cwe_aciklama = {"CWE-787": "Writes past end of buffer.", "CWE-125": "Reads past end of buffer."}
        cwe_ornek = {
            "CWE-787": {"lang": "C", "skor": 0.72, "kod": "strcpy(b, s);", "diff": "- strcpy(b, s);\n+ strncpy(b, s, sizeof(b)-1);"},
        }
        prompt = rag.hakem_promptu("strcpy(buf, in);", "C", ["CWE-787", "CWE-125"], cwe_ornek, "rag", "nr")
        self.assertIn("Out-of-bounds Write", prompt)
        self.assertIn("Fix Diff:", prompt)
        self.assertIn("strncpy", prompt)

    def test_on_bir_dilin_tamami_uzanti_ve_icerikten_taninir(self):
        from ortak import dil_bul

        ornekler = [
            ("a.py", "def f(): pass", "Python"),
            ("a.php", "<?php echo 1; ?>", "PHP"),
            ("a.js", "const x = 1;", "JavaScript"),
            ("a.ts", "const x: number = 1;", "TypeScript"),
            ("a.rb", "def f; end", "Ruby"),
            ("a.java", "class A {}", "Java"),
            ("a.go", "package main", "Go"),
            ("a.cs", "using System;", "C#"),
            ("a.sh", "#!/bin/sh\necho hi", "Shell"),
            ("a.c", "int main() { return 0; }", "C"),
            ("a.cpp", "#include <vector>", "C++"),
        ]
        for ad, kod, beklenen in ornekler:
            self.assertEqual(dil_bul(kod, ad), beklenen)

    def test_bellek_cwe_siniflari_bellek_guvenli_dillerde_elenir(self):
        from ortak import dil_icin_gecerli_cwe

        for bellek_guvenli in ("Python", "PHP", "JavaScript", "TypeScript", "Ruby", "Java", "Go", "C#", "Shell"):
            for bellek_cwe in ("CWE-787", "CWE-125", "CWE-416"):
                self.assertFalse(dil_icin_gecerli_cwe(bellek_cwe, bellek_guvenli))
        for native in ("C", "C++"):
            self.assertTrue(dil_icin_gecerli_cwe("CWE-787", native))
            self.assertTrue(dil_icin_gecerli_cwe("CWE-125", native))

    def test_on_iki_ornek_dosyanin_tamami_mevcut_ve_11_dili_kapsar(self):
        import os
        from toplu_test import ORNEK_BEKLENEN

        self.assertEqual(len(ORNEK_BEKLENEN), 12)
        diller = set()
        for yol, dil, beklenen, cwes in ORNEK_BEKLENEN:
            self.assertTrue(os.path.isfile(yol), f"Eksik demo dosyası: {yol}")
            diller.add(dil)
            if beklenen == "Safe":
                self.assertEqual(cwes, [])
            else:
                self.assertTrue(bool(cwes))
        self.assertEqual(len(diller), 11)

    def test_kor_test_32_semasi_ve_11_dil_dengesi_gecerli(self):
        import os
        self.assertTrue(os.path.isfile("kor_test_32.json"))
        with open("kor_test_32.json", encoding="utf-8") as f:
            veri = json.load(f)
        self.assertEqual(len(veri), 32)
        self.assertEqual(sum(1 for x in veri if x["beklenen"] == "Safe"), 16)
        self.assertEqual(sum(1 for x in veri if x["beklenen"] == "Vulnerable"), 16)
        self.assertEqual(len({x["lang"] for x in veri}), 11)

    def test_toplu_test_birlesik_puanlama_dogru_hesaplar(self):
        from toplu_test import ozet_hesapla

        ornekler = [
            {"beklenen": "Safe", "durum": "bulgu_yok", "cwe_ajan": [], "gercek": []},
            {"beklenen": "Safe", "durum": "aday_ajan", "cwe_ajan": ["CWE-89"], "gercek": []},
            {"beklenen": "Vulnerable", "durum": "bulgu", "cwe_ajan": ["CWE-78"], "gercek": ["CWE-78"]},
            {"beklenen": "Vulnerable", "durum": "aday_ajan", "cwe_ajan": ["CWE-125", "CWE-787"], "gercek": ["CWE-787"]},
        ]
        oz = ozet_hesapla(ornekler)
        self.assertEqual(oz["n"], 4)
        self.assertEqual(oz["fp"], 1)
        self.assertEqual(oz["tp"], 2)
        self.assertEqual(oz["t1"], 2)  # 1 Safe + 1 CWE-78
        self.assertEqual(oz["t3"], 3)  # + CWE-787 top-3'te
        self.assertEqual(oz["a1"], 3)  # CWE-125 ve CWE-787 aynı bellek ailesinde

    def test_kod_belirtecleri_cagri_bigram_ve_snake_case_ayirir(self):
        from rag_motoru import _kod_belirtecleri

        toks = _kod_belirtecleri("subprocess.check_output(user_cmd)", "Python")
        self.assertIn("subprocess.check_output", toks)
        self.assertIn("check", toks)
        self.assertIn("output", toks)
        self.assertIn("user", toks)
        self.assertIn("cmd", toks)

    def test_rrf_bos_ve_gecersiz_cwe_girdilerinde_dayanikli(self):
        from agent import _rrf_cwe_birlestir

        self.assertEqual(_rrf_cwe_birlestir("Python", [], None, [], []), [])
        sonuc = _rrf_cwe_birlestir("Python", ["CWE-99999", "CWE-787"], ["CWE-89"], [], ["CWE-89"])
        self.assertEqual(sonuc, ["CWE-89"])

    def test_cwe_kanoniklestirme_ve_aile_eslesmesi_tutarli(self):
        from ortak import akraba_mi, kanonik_yap

        self.assertEqual(kanonik_yap("cwe-120"), "CWE-787")
        self.assertTrue(akraba_mi("CWE-787", "CWE-125"))
        self.assertTrue(akraba_mi("CWE-78", "CWE-94"))
        self.assertFalse(akraba_mi("CWE-89", "CWE-787"))

    def test_sonlandir_kanit_yetersiz_iken_guvenli_karara_donusmez(self):
        # 1) Ajan hic kod okumadan gecersiz JSON donerse tek-turlu 'Safe' sonucu 'bulgu yok' yapamaz (fail-closed)
        rag = _sahte_rag()
        rag.analiz_et = Mock(return_value=("**Explanation**: Safe.\n**Status**: Safe\n**CWE**: None", {}))
        istemci = SimpleNamespace(chat=lambda **_: {"message": {"content": "gecersiz-json"}})
        with patch("agent.yerel_ollama", return_value=istemci), patch("agent_araclari.yerel_ollama"):
            rapor, sonuc = analiz_et(rag, "print(1)", dil_ipucu="Python")
        self.assertTrue(rapor.startswith("**Durum:** Kanıt yetersiz"))
        self.assertNotIn("bulgu yok", rapor)
        self.assertEqual(sonuc["adimlar"], [])
        self.assertEqual(sonuc["durum"], "kanit_yetersiz")

        # 2) on_siniflandir 'Safe' donse bile ajan kod okumadan kanit_yetersiz derse yine fail-closed kalir
        rag2 = _sahte_rag()
        rag2.analiz_promptu = Mock(return_value="p")
        yanitlar = iter([
            "**Explanation**: Safe.\n**Status**: Safe\n**CWE**: None",  # _on_siniflandir
            json.dumps({"durum": "kanit_yetersiz", "bulgular": [], "adaylar": []}),  # adim 1 (kod_oku yok)
            json.dumps({"durum": "kanit_yetersiz", "bulgular": [], "adaylar": []}),  # adim 2
            json.dumps({"durum": "kanit_yetersiz", "bulgular": [], "adaylar": []}),  # adim 3
            json.dumps({"durum": "kanit_yetersiz", "bulgular": [], "adaylar": []}),  # adim 4
        ])
        istemci2 = SimpleNamespace(chat=lambda **_: {"message": {"content": next(yanitlar)}})
        with patch("agent.yerel_ollama", return_value=istemci2), patch("agent_araclari.yerel_ollama"):
            rapor2, sonuc2 = analiz_et(rag2, "print(1)", dil_ipucu="Python")
        self.assertTrue(rapor2.startswith("**Durum:** Kanıt yetersiz"))
        self.assertEqual(sonuc2["durum"], "kanit_yetersiz")

    def test_sonuc_yapilandirilmis_alanlari_ve_rapor_ozetle(self):
        from degerlendir_ajan import rapor_ozetle

        # Yapilandirilmis sonuc sozlugu metin degisse bile dogru durum ve CWE dondurur
        durum, cweler = rapor_ozetle("degismis serbest metin", {"durum": "aday_yedek", "cweler": ["cwe-120", "CWE-125"]})
        self.assertEqual(durum, "aday_yedek")
        self.assertEqual(cweler, ["CWE-787", "CWE-125"])

        # Gercek analiz_et donusu hakem_calisti, hakem_sure_sn, durum ve cweler alanlarini doldurur
        rag = _sahte_rag()
        yanitlar = iter([
            {"arac": "kod_oku", "argumanlar": {}},
            {"durum": "aday", "bulgular": [], "adaylar": [{
                "cwe": "CWE-89", "gerekce": "Direct SQL.",
                "kanit": [{"id": "K1", "satir": 1, "alinti": "<?php $q = 'x'; ?>"}],
            }]},
        ])
        istemci = SimpleNamespace(chat=lambda **_: {"message": {"content": json.dumps(next(yanitlar))}})
        with patch("agent.yerel_ollama", return_value=istemci), patch("agent_araclari.yerel_ollama"):
            rapor, sonuc = analiz_et(rag, "<?php $q = 'x'; ?>", dil_ipucu="PHP")
        self.assertEqual(sonuc["durum"], "aday_ajan")
        self.assertEqual(sonuc["cweler"][0], "CWE-89")
        self.assertIn("hakem_calisti", sonuc)
        self.assertIn("hakem_sure_sn", sonuc)
        self.assertEqual(rapor_ozetle(rapor, sonuc)[0], "aday_ajan")

    def test_teslim_modelfile_ve_dogrulama_dosyalari_mevcut(self):
        import os

        for yol in (
            "Modelfile",
            "Modelfile.ft",
            "Modelfile.qwen3emb",
            os.path.join("dogrulama", "val_v3_clean.jsonl"),
            os.path.join("dogrulama", "val_dogrula.py"),
            os.path.join("dogrulama", "val80_arbiter_v1_results.json"),
            os.path.join("dogrulama", "val80_kod-analiz-ft-v4_results.json"),
            os.path.join("dogrulama", "val80_kod-analiz-ft-v5_results.json"),
        ):
            self.assertTrue(os.path.isfile(yol), f"Eksik teslim/doğrulama dosyası: {yol}")
        with open(os.path.join("dogrulama", "val_v3_clean.jsonl"), encoding="utf-8") as f:
            satirlar = [json.loads(s) for s in f if s.strip()]
        self.assertEqual(len(satirlar), 220)


if __name__ == "__main__":
    unittest.main()
