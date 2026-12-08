from typing import List, Optional, Dict, Any
from pydantic import BaseModel, Field

class AnalysisRequest(BaseModel):
    """Solicitud de análisis para un mensaje entrante."""
    mensaje: str = Field(..., description="Texto del mensaje a analizar")
    cliente_id: Optional[str] = Field(None, description="Identificador opcional del cliente o remitente")
    mensaje_id: Optional[int] = Field(None, description="Identificador único del mensaje")
    canal: Optional[str] = Field("api", description="Canal de origen (whatsapp, telegram, email, api)")

class SemanticMatch(BaseModel):
    """Información de coincidencia con un patrón delictivo del banco de vectores."""
    patron_id: Optional[str] = None
    categoria: str = "desconocido"
    texto_referencia: str = ""
    similitud: float = 0.0

class AnalysisResult(BaseModel):
    """Resultado unificado y detallado del análisis de Spear Phishing."""
    clasificacion: str = Field(..., description="'phishing' o 'legit'")
    riesgo: float = Field(..., description="Nivel de riesgo estimado entre 0.0 y 1.0")
    ia_clase: str = Field("LABEL_0", description="Etiqueta técnica (LABEL_0 o LABEL_1)")
    indicadores: List[str] = Field(default_factory=list, description="Indicadores detectados por reglas heurísticas")
    recurrente: bool = Field(False, description="Indica si este mensaje exacto ya había sido registrado antes")
    
    # Metadatos enriquecidos
    similitud_semantica: float = Field(0.0, description="Puntuación máxima de similitud con ataques conocidos")
    modelo_phishing_prob: float = Field(0.0, description="Probabilidad de phishing según el modelo DistilBERT fine-tuneado")
    patron_similar: Optional[str] = Field(None, description="Descripción de la categoría de ataque similar")
    explicacion: Optional[str] = Field(None, description="Resumen legible de por qué se consideró sospechoso")
    idioma: str = Field("es", description="Idioma detectado")

    def to_legacy_dict(self) -> Dict[str, Any]:
        """Retorna el formato 100% compatible con versiones previas y n8n."""
        return {
            "clasificacion": self.clasificacion,
            "riesgo": self.riesgo,
            "ia_clase": self.ia_clase,
            "indicadores": self.indicadores,
            "recurrente": self.recurrente,
            "similitud_semantica": self.similitud_semantica,
            "modelo_phishing_prob": self.modelo_phishing_prob,
            "patron_similar": self.patron_similar,
            "explicacion": self.explicacion,
            "idioma": self.idioma
        }

class FeedbackPayload(BaseModel):
    """Payload para registrar retroalimentación humana (Active Learning)."""
    mensaje_id: Optional[int] = None
    texto: str
    etiqueta_real: int = Field(..., ge=0, le=1, description="1 para Phishing, 0 para Legítimo")
    categoria: Optional[str] = Field("spear_phishing_reportado", description="Tipo de delito o contexto")
    reportado_por: Optional[str] = Field("usuario", description="Origen de la validación")
