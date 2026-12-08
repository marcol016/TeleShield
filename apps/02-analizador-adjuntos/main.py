import hashlib
import io
import logging
import os
from pathlib import Path
from typing import Any, Dict, List

import clamd
import uvicorn
from dotenv import load_dotenv
from fastapi import FastAPI, File, Form, UploadFile

load_dotenv()

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")

CLAMAV_HOST = os.getenv("CLAMAV_HOST", "").strip()
CLAMAV_PORT = int(os.getenv("CLAMAV_PORT", "3310"))

DANGEROUS_EXTENSIONS = {
    ".exe", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".scr",
    ".js", ".jse", ".jar", ".com", ".pif", ".hta", ".elf", ".sh",
}

EICAR_SIGNATURE = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

SUSPICIOUS_PATTERNS = [
    b"wscript.shell",
    b"powershell -enc",
    b"powershell -e ",
    b"cmd.exe /c",
    b"autoopen",
    b"document_open",
    b"eval(atob(",
    b"activexobject",
]

app = FastAPI(title="TeleShield - Analizador de Adjuntos", version="2.0.0")


def try_clamav_scan(raw_bytes: bytes) -> Dict[str, Any]:
    """Intenta escanear con ClamAV vía instream si CLAMAV_HOST está configurado y activo."""
    if not CLAMAV_HOST:
        return {"available": False}
    try:
        cd = clamd.ClamdNetworkSocket(host=CLAMAV_HOST, port=CLAMAV_PORT, timeout=5)
        cd.ping()
        result = cd.instream(io.BytesIO(raw_bytes))
        status, virus_name = result.get("stream", ("OK", None))
        return {
            "available": True,
            "infected": status == "FOUND",
            "virus": virus_name or "Ninguno",
        }
    except Exception as exc:
        logging.info(f"ClamAV no disponible en {CLAMAV_HOST}:{CLAMAV_PORT} ({exc}). Usando escáner heurístico local.")
        return {"available": False}


def heuristic_scan(raw_bytes: bytes, filename: str) -> Dict[str, Any]:
    """Escáner estático ligero sin dependencias externas (magic bytes, EICAR, extensiones, scripts)."""
    lower_name = (filename or "").lower()
    ext = Path(lower_name).suffix
    indicators: List[str] = []
    score = 0.0
    threat = "Ninguno"

    if EICAR_SIGNATURE in raw_bytes:
        return {
            "es_malicioso": True,
            "archivo_score": 1.0,
            "virus": "EICAR-Test-Signature",
            "indicadores": ["firma_eicar"],
        }

    # Detección de binarios ejecutables por magic bytes (incluso renombrados a .pdf/.jpg)
    if raw_bytes.startswith(b"MZ"):
        indicators.append("binario_pe_windows")
        score = max(score, 0.85)
        threat = "Executable.PE.Detected"
    elif raw_bytes.startswith(b"\x7fELF"):
        indicators.append("binario_elf_linux")
        score = max(score, 0.85)
        threat = "Executable.ELF.Detected"

    # Detección de doble extensión (ej. factura.pdf.exe)
    parts = lower_name.split(".")
    if len(parts) >= 3 and f".{parts[-1]}" in DANGEROUS_EXTENSIONS:
        indicators.append("doble_extension_peligrosa")
        score = max(score, 0.90)
        threat = "Suspicious.DoubleExtension"

    if ext in DANGEROUS_EXTENSIONS:
        indicators.append(f"extension_riesgo:{ext}")
        score = max(score, 0.70)
        if threat == "Ninguno":
            threat = f"RiskyExtension.{ext.lstrip('.')}"

    lower_sample = raw_bytes[:512_000].lower()
    matched_scripts = [pat.decode("ascii", "ignore") for pat in SUSPICIOUS_PATTERNS if pat in lower_sample]
    if matched_scripts:
        indicators.append("script_o_macro_sospechoso")
        score = max(score, 0.75)
        if threat == "Ninguno":
            threat = "Suspicious.ScriptOrMacro"

    return {
        "es_malicioso": score >= 0.70,
        "archivo_score": round(min(1.0, score), 2),
        "virus": threat,
        "indicadores": indicators,
    }


@app.get("/health")
async def health():
    clamav_ok = False
    if CLAMAV_HOST:
        try:
            cd = clamd.ClamdNetworkSocket(host=CLAMAV_HOST, port=CLAMAV_PORT, timeout=2)
            cd.ping()
            clamav_ok = True
        except Exception:
            clamav_ok = False
    return {
        "status": "ok",
        "service": "02-analizador-adjuntos",
        "clamav_connected": clamav_ok,
        "scanner_mode": "clamav+heuristic" if clamav_ok else "heuristic_local",
    }


@app.post("/upload/")
async def upload_file(
    data: UploadFile = File(...),
    mensaje_id: int = Form(0),
):
    raw_bytes = await data.read()
    filename = data.filename or "archivo.bin"
    sha256 = hashlib.sha256(raw_bytes).hexdigest()

    clam_res = try_clamav_scan(raw_bytes)
    heur_res = heuristic_scan(raw_bytes, filename)

    es_malicioso = bool(clam_res.get("infected")) or bool(heur_res["es_malicioso"])
    archivo_score = 1.0 if clam_res.get("infected") else heur_res["archivo_score"]
    virus_name = clam_res["virus"] if clam_res.get("infected") else heur_res["virus"]

    if archivo_score >= 0.70:
        veredicto = "PELIGROSO"
    elif archivo_score >= 0.35:
        veredicto = "SOSPECHOSO"
    else:
        veredicto = "LIMPIO"

    return {
        "status": "success",
        "mensaje_id": mensaje_id,
        "scanner_mode": "clamav+heuristic" if clam_res.get("available") else "heuristic_local",
        "sha256": sha256,
        "size_bytes": len(raw_bytes),
        "analysis": {
            "archivo_nombre": filename,
            "veredicto": veredicto,
            "es_malicioso": es_malicioso,
            "virus": virus_name,
            "archivo_score": archivo_score,
            "indicadores": heur_res["indicadores"],
        },
    }


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=int(os.getenv("ANALIZADOR_PORT", "8001")))
