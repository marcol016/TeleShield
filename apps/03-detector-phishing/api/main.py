import os
import sys
from pathlib import Path

import uvicorn
from fastapi import FastAPI

BASE_DIR = Path(__file__).resolve().parents[1]
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from core.engine import SpearGuard
from core.types import AnalysisRequest, FeedbackPayload

app = FastAPI(title="TeleShield - Detector de Phishing", version="2.0.0")
engine = SpearGuard()


@app.get("/health")
async def health():
    return {
        "status": "ok",
        "service": "03-detector-phishing",
        "patterns_loaded": len(engine.vector_bank._patterns),
    }


@app.post("/analyze")
async def run_analysis(payload: AnalysisRequest):
    result = engine.analyze(
        text=payload.mensaje,
        cliente_id=payload.cliente_id,
        mensaje_id=payload.mensaje_id,
        canal=payload.canal or "api",
    )
    return result.to_legacy_dict()


@app.post("/feedback")
async def register_feedback(payload: FeedbackPayload):
    return engine.register_feedback(
        text=payload.texto,
        is_phishing=(payload.etiqueta_real == 1),
        categoria=payload.categoria or "reporte_usuario",
        reportado_por=payload.reportado_por or "usuario",
        mensaje_id=payload.mensaje_id,
    )


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=int(os.getenv("DETECTOR_PORT", "8002")))
