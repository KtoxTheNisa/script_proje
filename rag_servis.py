import hmac
import json
import os
import re
import time
import uuid

from flask import Flask, Response, jsonify, request, stream_with_context

from agent import analiz_et, iz_ozeti
from ortak import VARSAYILAN_EMB, VARSAYILAN_LLM, ollama_secenekleri, yerel_ollama
from rag_motoru import VulnRAG

MODEL_ADI = os.environ.get("RAG_MODEL_NAME", "kod-analiz-rag")
LLM_MODEL = VARSAYILAN_LLM
EMB_MODEL = VARSAYILAN_EMB
HOST = os.environ.get("RAG_HOST", "127.0.0.1").strip() or "127.0.0.1"
PORT = int(os.environ.get("PORT", "8000"))
VARSAYILAN_ORIGINLER = (
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "http://localhost:8080",
    "http://127.0.0.1:8080",
)


def izinli_originler():
    ham = os.environ.get("RAG_ALLOWED_ORIGINS", "").strip()
    kaynak = ham.split(",") if ham else VARSAYILAN_ORIGINLER
    return {o.strip().rstrip("/") for o in kaynak if o.strip() and o.strip() != "*"}


app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 512 * 1024

print(f"RAG veritabanı yükleniyor (LLM={LLM_MODEL}, Embed={EMB_MODEL})...")
rag = VulnRAG(llm_model=LLM_MODEL, emb_model=EMB_MODEL)
print(f"Hazır! Toplam RAG örneği: {len(rag.kod_docs)}")


@app.after_request
def cors_ekle(resp):
    origin = (request.headers.get("Origin") or "").strip().rstrip("/")
    if origin and origin in izinli_originler():
        resp.headers["Access-Control-Allow-Origin"] = origin
        resp.headers["Vary"] = "Origin"
        resp.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization"
        resp.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
    return resp


@app.before_request
def api_anahtari_kontrol_et():
    if request.endpoint not in ("modeller", "chat_completions") or request.method == "OPTIONS":
        return None
    beklenen = os.environ.get("RAG_API_KEY", "").strip()
    if not beklenen:
        return jsonify(error={"message": "RAG_API_KEY sunucuda yapılandırılmadı."}), 503
    tur, _, anahtar = request.headers.get("Authorization", "").partition(" ")
    if tur.lower() != "bearer" or not hmac.compare_digest(anahtar.encode("utf-8"), beklenen.encode("utf-8")):
        return jsonify(error={"message": "Geçerli bir Bearer API anahtarı gerekiyor."}), 401, {
            "WWW-Authenticate": "Bearer",
        }


def webui_arka_plan_gorevi_mi(mesaj):
    m = mesaj.strip()
    baslik = re.match(
        r"### Task:\s*(?:generate a concise|generate 1-3 broad tags|suggest 3-5 relevant follow-up)\b",
        m, re.I,
    )
    if not baslik:
        return False
    kalan = m[baslik.end():].partition("\n")[2]
    gecmis_basligi = re.search(r"(?mi)^(?:### Chat History:|<chat_history>)[ \t]*\r?$", kalan)
    return bool(gecmis_basligi) or not kod_iceriyor_mu(kalan)


def kod_iceriyor_mu(mesaj):
    """Kullanıcı mesajının kaynak kod mu yoksa düz metin takip sorusu mu olduğunu ayırt eder."""
    m = (mesaj or "").strip()
    if "```" in m:
        return True
    if re.fullmatch(r"\s*[\w.]+\([^\n]*\)\s*;?", m):
        return True
    if re.search(r"(?m)^[ \t]*[A-Za-z_]\w*[ \t]*=(?!=)[ \t]*\S", m):
        return True
    kod_ipuclari = (
        r"(?m)^\s*(def |class |import |from |function |const |let |var |public |private |#include |#!/bin/|<\?php)",
        r"[{};]",
        r"\b(SELECT|INSERT|UPDATE|DELETE)\b.*\b(FROM|INTO|SET)\b",
        r"\w+\s*\([^)]*\)\s*[:{]?",
        r"\$[a-zA-Z_]\w*\s*=",
    )
    eslesme_say = sum(1 for pat in kod_ipuclari if re.search(pat, m))
    return eslesme_say >= 2 or ("\n" in m and eslesme_say >= 1)


def mesaj_metni(icerik):
    if isinstance(icerik, str):
        return icerik
    if isinstance(icerik, list):
        return "\n".join(
            parca["text"] for parca in icerik
            if isinstance(parca, dict) and isinstance(parca.get("text"), str)
        )
    return ""


def rag_ozet_kutusu(sonuc):
    satirlar = [
        f"**RAG Vektör Eşleşmeleri** *(Dil: {sonuc['dil']} | {len(sonuc['ornekler'])} referans - np.dot)*",
    ]
    for o in sonuc["ornekler"]:
        satirlar.append(f"- **{o['cve']}** ({o['lang']}) — `{o['cwe_names']}` — `np.dot = {o['skor']:.3f}`")
    satirlar.append("\n---\n")
    return "\n".join(satirlar)


@app.route("/", methods=["GET"])
def durum():
    return jsonify({
        "durum": "calisiyor",
        "servis": MODEL_ADI,
        "llm_model": LLM_MODEL,
        "embed_model": EMB_MODEL,
        "rag_ornek_sayisi": len(rag.kod_docs),
    })


@app.route("/v1/models", methods=["GET", "OPTIONS"])
@app.route("/models", methods=["GET", "OPTIONS"])
def modeller():
    if request.method == "OPTIONS":
        return ("", 204)
    return jsonify({
        "object": "list",
        "data": [{"id": MODEL_ADI, "object": "model", "created": int(time.time()), "owned_by": "local-rag"}],
    })


@app.route("/v1/chat/completions", methods=["POST", "OPTIONS"])
@app.route("/chat/completions", methods=["POST", "OPTIONS"])
def chat_completions():
    if request.method == "OPTIONS":
        return ("", 204)

    veri = request.get_json(force=True, silent=True)
    if not isinstance(veri, dict):
        return jsonify(error={"message": "JSON nesnesi gerekiyor."}), 400
    mesajlar = veri.get("messages") or []
    if not isinstance(mesajlar, list) or any(not isinstance(m, dict) for m in mesajlar):
        return jsonify(error={"message": "messages bir mesaj dizisi olmalı."}), 400
    akis = bool(veri.get("stream", False))

    son_indeks = next((i for i in range(len(mesajlar) - 1, -1, -1) if mesajlar[i].get("role") == "user"), len(mesajlar))
    son_mesaj = mesaj_metni(mesajlar[son_indeks].get("content")) if son_indeks < len(mesajlar) else ""

    if webui_arka_plan_gorevi_mi(son_mesaj):
        yanit = yerel_ollama().chat(
            model=LLM_MODEL,
            messages=[{"role": m.get("role", "user"), "content": mesaj_metni(m.get("content"))} for m in mesajlar],
            options=ollama_secenekleri(num_ctx=2048, temperature=0, num_predict=80),
        )
        return tek_parca_cevap(yanit["message"]["content"], akis)

    max_tokens = veri.get("max_tokens") or 1400
    if type(max_tokens) is not int or max_tokens < 0:
        return jsonify(error={"message": "max_tokens pozitif bir tam sayı olmalı."}), 400
    ayarlar = ollama_secenekleri(
        num_ctx=8192,
        temperature=0,
        repeat_penalty=1.08,
        num_predict=min(max_tokens, 1400),
    )

    gecmis = []
    for m in mesajlar[:son_indeks][-6:]:
        rol = m.get("role", "user")
        if rol in ("user", "assistant"):
            gecmis.append({"role": rol, "content": mesaj_metni(m.get("content"))[:1800]})

    if kod_iceriyor_mu(son_mesaj):
        def ajan_raporu():
            rapor, sonuc = analiz_et(rag, son_mesaj, gecmis=gecmis, max_tok=ayarlar["num_predict"])
            eslesmeler = rag_ozet_kutusu(sonuc) if sonuc["ornekler"] else ""
            return f"{eslesmeler}**Araç sırası:** {iz_ozeti(sonuc)}\n\n{rapor}"

        return tek_parca_cevap(ajan_raporu, akis)

    sistem_notu = {
        "role": "system",
        "content": "You are an application security assistant. Answer the user's follow-up question clearly and concisely in English ONLY using Latin/ASCII characters. NEVER output Chinese characters.",
    }
    sohbet_mesajlari = [sistem_notu] + gecmis + [{"role": "user", "content": son_mesaj + "\n\n(Answer in English only.)"}]

    if not akis:
        yanit = yerel_ollama().chat(model=LLM_MODEL, messages=sohbet_mesajlari, options=ayarlar)
        return tek_parca_cevap(yanit["message"]["content"].strip(), False)

    istek_id = "chatcmpl-" + uuid.uuid4().hex[:12]
    zaman = int(time.time())

    def uret():
        for parca in yerel_ollama().chat(model=LLM_MODEL, messages=sohbet_mesajlari, options=ayarlar, stream=True):
            token = parca.get("message", {}).get("content", "")
            if token:
                pkt = {
                    "id": istek_id, "object": "chat.completion.chunk", "created": zaman, "model": MODEL_ADI,
                    "choices": [{"index": 0, "delta": {"content": token}, "finish_reason": None}],
                }
                yield f"data: {json.dumps(pkt, ensure_ascii=False)}\n\n"

        son = {
            "id": istek_id, "object": "chat.completion.chunk", "created": zaman, "model": MODEL_ADI,
            "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
        }
        yield f"data: {json.dumps(son, ensure_ascii=False)}\n\n"
        yield "data: [DONE]\n\n"

    return Response(stream_with_context(uret()), mimetype="text/event-stream")


def tek_parca_cevap(icerik, akis):
    istek_id = "chatcmpl-" + uuid.uuid4().hex[:12]
    zaman = int(time.time())
    if akis:
        def tek_akis():
            if callable(icerik):
                yield ": analiz basladi\n\n"
            metin = icerik() if callable(icerik) else icerik
            p = {
                "id": istek_id, "object": "chat.completion.chunk", "created": zaman, "model": MODEL_ADI,
                "choices": [{"index": 0, "delta": {"role": "assistant", "content": metin}, "finish_reason": "stop"}],
            }
            yield f"data: {json.dumps(p, ensure_ascii=False)}\n\n"
            yield "data: [DONE]\n\n"
        return Response(stream_with_context(tek_akis()), mimetype="text/event-stream")

    metin = icerik() if callable(icerik) else icerik
    return jsonify({
        "id": istek_id, "object": "chat.completion", "created": zaman, "model": MODEL_ADI,
        "choices": [{"index": 0, "message": {"role": "assistant", "content": metin}, "finish_reason": "stop"}],
    })


if __name__ == "__main__":
    print(f"\nYerel bağlantı adresi                      : http://127.0.0.1:{PORT}/v1 (aktif dinleme: {HOST}:{PORT})")
    print(f"Docker Open WebUI için (RAG_HOST=0.0.0.0)  : http://host.docker.internal:{PORT}/v1")
    if not os.environ.get("RAG_API_KEY", "").strip():
        raise SystemExit("RAG_API_KEY ortam değişkeni ayarlanmalı.")
    app.run(host=HOST, port=PORT, threaded=True)
