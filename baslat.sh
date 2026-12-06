#!/usr/bin/env bash
set -e
cd -- "$(dirname -- "$0")"

echo "=== Yerel Kod Güvenliği RAG Servisi Başlatılıyor (Tamamen Offline Uyumlu) ==="

export EMB_MODEL="${EMB_MODEL:-qwen3-emb-06b}"
export LLM_MODEL="${LLM_MODEL:-kod-analiz-ft}"
if [[ -z "${RAG_API_KEY:-}" ]]; then
    echo "RAG_API_KEY ortam değişkeni ayarlanmalı." >&2
    exit 1
fi

echo "[1/3] Python kütüphaneleri kontrol ediliyor..."
if ! python3 -B -c "import chromadb, ollama, numpy, flask" 2>/dev/null; then
    echo "Gerekli Python paketleri eksik. Çevrimdışı kurulum paketlerini kontrol edin." >&2
    exit 1
fi

echo "[2/3] Yerel Ollama modelleri kontrol ediliyor..."
for model in "$EMB_MODEL" "$LLM_MODEL"; do
    if ! python3 -B -c "from ortak import yerel_ollama; import sys; yerel_ollama(5).show(sys.argv[1])" "$model" >/dev/null 2>&1; then
        echo "Ollama yerelde çalışmıyor veya $model modeli yüklü değil." >&2
        exit 1
    fi
done

echo "[3/3] Open WebUI uyumlu yerel RAG sunucusu açılıyor (Model: $LLM_MODEL)..."
python3 -B rag_servis.py
