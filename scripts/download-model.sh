#!/usr/bin/env bash
#
# Descarga el checkpoint NLP opcional (marco16/spear-phishing) y su tokenizer
# dentro de un entorno virtual aislado (.venv). El stack funciona sin este
# modelo, usando solo heuristicas + similitud semantica.
#
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
MODEL_ID="marco16/spear-phishing"
TOKENIZER_ID="distilbert-base-multilingual-cased"
DEST_DIR="${REPO_ROOT}/apps/03-detector-phishing/checkpoint-75"
VENV_DIR="${REPO_ROOT}/.venv"

if ! command -v python3 >/dev/null 2>&1; then
    echo "[ERROR] python3 no esta disponible en este sistema." >&2
    echo "        Instala Python 3 (p. ej. 'sudo apt install python3 python3-venv') y reintenta." >&2
    exit 1
fi

if ! python3 -c 'import venv' >/dev/null 2>&1; then
    echo "[ERROR] El modulo 'venv' de Python 3 no esta disponible." >&2
    echo "        En Debian/Ubuntu instala el paquete 'python3-venv' y reintenta." >&2
    exit 1
fi

if [ ! -d "${VENV_DIR}" ]; then
    echo "[INFO] Creando entorno virtual aislado en ${VENV_DIR}"
    python3 -m venv "${VENV_DIR}"
fi

PIP="${VENV_DIR}/bin/pip"
PYTHON="${VENV_DIR}/bin/python"

if [ ! -x "${PIP}" ] || [ ! -x "${PYTHON}" ]; then
    echo "[ERROR] El entorno virtual ${VENV_DIR} esta incompleto." >&2
    echo "        Borralo y vuelve a ejecutar este script." >&2
    exit 1
fi

echo "[INFO] Actualizando pip e instalando dependencias en .venv"
"${PIP}" install --upgrade pip
"${PIP}" install "huggingface_hub[cli]" transformers

echo "[INFO] Descargando ${MODEL_ID} en ${DEST_DIR}"
mkdir -p "${DEST_DIR}"

"${PYTHON}" - "${MODEL_ID}" "${TOKENIZER_ID}" "${DEST_DIR}" <<'PY'
import sys

from huggingface_hub import snapshot_download
from transformers import AutoTokenizer

model_id, tokenizer_id, dest_dir = sys.argv[1], sys.argv[2], sys.argv[3]

snapshot_download(repo_id=model_id, local_dir=dest_dir)
tokenizer = AutoTokenizer.from_pretrained(tokenizer_id)
tokenizer.save_pretrained(dest_dir)
print("[INFO] Checkpoint y tokenizer descargados.")
PY

echo "[INFO] Verificando archivos descargados en ${DEST_DIR}"
missing=0
for required in config.json tokenizer.json tokenizer_config.json vocab.txt; do
    if [ ! -f "${DEST_DIR}/${required}" ]; then
        echo "[ERROR] Falta ${DEST_DIR}/${required}" >&2
        missing=1
    fi
done

if [ ! -f "${DEST_DIR}/model.safetensors" ] && [ ! -f "${DEST_DIR}/pytorch_model.bin" ]; then
    echo "[ERROR] No se encontro el peso del modelo (model.safetensors o pytorch_model.bin)." >&2
    missing=1
fi

if [ "${missing}" -ne 0 ]; then
    echo "[ERROR] La descarga del modelo no dejo todos los archivos esperados." >&2
    exit 1
fi

echo "[OK] Modelo NLP listo en ${DEST_DIR}"
echo "     Si ya tenias el stack levantado, reinicia el detector:"
echo "     docker compose restart 03-detector-phishing"
