@echo off
setlocal
cd /d "%~dp0" || exit /b 1
chcp 65001 >nul
echo === Yerel Kod Guvenligi RAG Servisi Baslatiliyor (Tamamen Offline Uyumlu) ===

if "%EMB_MODEL%"=="" set EMB_MODEL=qwen3-emb-06b
if "%LLM_MODEL%"=="" set LLM_MODEL=kod-analiz-ft
if not defined RAG_API_KEY (
    echo RAG_API_KEY ortam degiskeni ayarlanmalidir.
    exit /b 1
)

echo [1/3] Python kutuphaneleri kontrol ediliyor...
python -B -c "import chromadb, ollama, numpy, flask" 2>nul || (
    echo Gerekli Python paketleri eksik. Cevrimdisi kurulum paketlerini kontrol edin.
    exit /b 1
)

echo [2/3] Yerel Ollama modelleri kontrol ediliyor...
python -B -c "from ortak import yerel_ollama; import sys; yerel_ollama(5).show(sys.argv[1])" "%EMB_MODEL%" >nul 2>&1 || (
    echo Ollama yerelde calismiyor veya %EMB_MODEL% modeli yuklu degil.
    exit /b 1
)
python -B -c "from ortak import yerel_ollama; import sys; yerel_ollama(5).show(sys.argv[1])" "%LLM_MODEL%" >nul 2>&1 || (
    echo Ollama yerelde calismiyor veya %LLM_MODEL% modeli yuklu degil.
    exit /b 1
)

echo [3/3] Open WebUI uyumlu yerel RAG sunucusu aciliyor (Model: %LLM_MODEL%)...
python -B rag_servis.py
