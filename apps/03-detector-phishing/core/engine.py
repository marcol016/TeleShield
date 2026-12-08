import os
import yaml
from typing import Dict, Any, Optional, Union
from core.types import AnalysisResult, AnalysisRequest, FeedbackPayload
from core.preprocessor import clean_text, compute_hash, detect_language
from core.rules import apply_rules
from storage import get_storage
from storage.base import BaseStorage
from model.embeddings import SemanticEmbedder
from model.vector_bank import VectorBank
from model.classifier import TransformerClassifier

class SpearGuard:
    """
    Motor central unificado de detección de Spear Phishing.
    Puede operar como herramienta standalone o acoplado a sistemas mayores.
    """

    def __init__(self, config_path_or_dict: Optional[Union[str, Dict[str, Any]]] = None):
        self.config = self._load_config(config_path_or_dict)
        self.storage: BaseStorage = get_storage(self.config)
        
        # Inicialización de componentes de IA
        model_cfg = self.config.get("model", {})
        self.embedder = SemanticEmbedder(
            model_name=model_cfg.get("name_or_path", "sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2"),
            device=model_cfg.get("device", "cpu")
        )
        self.vector_bank = VectorBank(embedder=self.embedder, storage=self.storage)

        # Clasificador DistilBERT fine-tuneado (opcional, carga perezosa)
        classifier_cfg = self.config.get("classifier", {})
        default_dir = os.path.join(os.path.dirname(__file__), "..", "checkpoint-75")
        self.classifier = TransformerClassifier(
            model_dir=classifier_cfg.get("model_dir") or default_dir,
            device=classifier_cfg.get("device", "cpu"),
            max_length=classifier_cfg.get("max_length", 256),
            enabled=classifier_cfg.get("enabled", True),
        )

    def _load_config(self, config_source: Optional[Union[str, Dict[str, Any]]]) -> Dict[str, Any]:
        """Carga la configuración desde dict, archivo YAML o el archivo por defecto."""
        if isinstance(config_source, dict):
            return config_source
        
        config_path = config_source or os.path.join(
            os.path.dirname(__file__), "..", "config", "default_config.yaml"
        )
        
        if os.path.exists(config_path):
            try:
                with open(config_path, "r", encoding="utf-8") as f:
                    return yaml.safe_load(f) or {}
            except Exception as e:
                print(f"⚠️ Error leyendo config {config_path}: {e}")
                
        return {}

    def analyze(
        self,
        text: str,
        cliente_id: Optional[str] = None,
        mensaje_id: Optional[int] = None,
        canal: Optional[str] = "direct"
    ) -> AnalysisResult:
        """
        Ejecuta el análisis integral de Spear Phishing:
        1. Deduplicación por hash (memoria).
        2. Detección de idioma.
        3. Preprocesamiento y normalización.
        4. Motor heurístico de reglas e indicadores.
        5. Motor semántico vectorial (Sentence Transformers / Embeddings).
        6. Fusión y cálculo de riesgo ponderado.
        7. Persistencia desacoplada.
        """
        if not text:
            return AnalysisResult(
                clasificacion="legit",
                riesgo=0.0,
                ia_clase="LABEL_0",
                indicadores=[],
                recurrente=False,
                idioma="es"
            )

        # 1. Deduplicación por hash
        texto_limpio = clean_text(text)
        h = compute_hash(texto_limpio)
        exists, previous_risk = self.storage.check_memory(h)

        # 2. Detección de idioma
        idioma_real = detect_language(text)

        # 3. Reglas heurísticas
        puntos_reglas, indicadores = apply_rules(texto_limpio)

        # 4. Similitud semántica con patrones delictivos
        similitud_semantica, categoria_match, ref_text = self.vector_bank.find_most_similar(texto_limpio)

        # 5. Cálculo de riesgo ponderado según configuración
        det_cfg = self.config.get("detection", {})
        mode = det_cfg.get("mode", "hybrid")
        threshold = det_cfg.get("risk_threshold", 0.60)
        sim_threshold = det_cfg.get("semantic_similarity_threshold", 0.78)
        weights = det_cfg.get("weights", {"heuristic_rules": 0.45, "semantic_similarity": 0.55})

        w_rules = weights.get("heuristic_rules", 0.45)
        w_sem = weights.get("semantic_similarity", 0.55)

        if mode == "semantic_only":
            riesgo_total = similitud_semantica
        elif mode == "rules_only":
            riesgo_total = puntos_reglas
        else: # hybrid
            weighted = (puntos_reglas * w_rules) + (similitud_semantica * w_sem)
            riesgo_total = max(weighted, puntos_reglas * 0.90)
            # Si supera el umbral de similitud semántica con un patrón conocido muy cercano, elevar riesgo
            if similitud_semantica >= sim_threshold:
                riesgo_total = max(riesgo_total, 0.75)
                if "patron_semantico_conocido" not in indicadores:
                    indicadores.append("patron_semantico_conocido")

        # 5b. Clasificador DistilBERT fine-tuneado (señal adicional de phishing)
        model_pred = self.classifier.predict(texto_limpio)
        modelo_phishing_prob = float(model_pred.get("phishing_prob", 0.0))
        if model_pred.get("disponible"):
            riesgo_total = max(riesgo_total, modelo_phishing_prob)
            if modelo_phishing_prob >= threshold and "modelo_distilbert_phishing" not in indicadores:
                indicadores.append("modelo_distilbert_phishing")

        riesgo_total = round(min(1.0, max(0.0, float(riesgo_total))), 2)
        is_phishing = riesgo_total >= threshold
        clasificacion = "phishing" if is_phishing else "legit"
        ia_clase = "LABEL_1" if is_phishing else "LABEL_0"

        # 6. Explicación legible
        explicacion_parts = []
        if model_pred.get("disponible") and modelo_phishing_prob > 0.30:
            explicacion_parts.append(f"Modelo DistilBERT: {int(modelo_phishing_prob*100)}% probabilidad de phishing")
        if categoria_match and similitud_semantica > 0.65:
            explicacion_parts.append(f"Alta similitud ({int(similitud_semantica*100)}%) con estafa de tipo '{categoria_match}'")
        if indicadores:
            explicacion_parts.append(f"Indicadores detectados: {', '.join(indicadores)}")
        if not explicacion_parts:
            explicacion_parts.append("Mensaje sin patrones delictivos evidentes")

        resultado = AnalysisResult(
            clasificacion=clasificacion,
            riesgo=riesgo_total,
            ia_clase=ia_clase,
            indicadores=indicadores,
            recurrente=exists,
            similitud_semantica=similitud_semantica,
            modelo_phishing_prob=modelo_phishing_prob,
            patron_similar=categoria_match,
            explicacion=" | ".join(explicacion_parts),
            idioma=idioma_real
        )

        # 7. Guardado desacoplado
        self.storage.save_analysis(
            hash_str=h,
            texto=texto_limpio,
            resultado=resultado.to_legacy_dict(),
            cliente_id=cliente_id,
            mensaje_id=mensaje_id,
            idioma=idioma_real
        )

        return resultado

    def register_feedback(
        self,
        text: str,
        is_phishing: bool,
        categoria: str = "reporte_usuario",
        reportado_por: str = "usuario",
        mensaje_id: Optional[int] = None
    ) -> Dict[str, Any]:
        """
        Registra la retroalimentación de un usuario (Active Learning).
        Si se confirma como phishing, se indexa inmediatamente al banco de vectores.
        """
        label = 1 if is_phishing else 0
        texto_limpio = clean_text(text)

        # 1. Guardar en base de datos
        self.storage.save_feedback(
            texto=texto_limpio,
            etiqueta_real=label,
            categoria=categoria,
            reportado_por=reportado_por,
            mensaje_id=mensaje_id
        )

        # 2. Si es phishing, añadir al banco de vectores instantáneamente
        if label == 1:
            self.vector_bank.add_pattern(
                text=texto_limpio,
                category=categoria,
                label=1
            )
            accion = "Patrón malicioso indexado de inmediato al banco de vectores"
        else:
            accion = "Muestra legítima registrada para futuro ajuste"

        return {
            "status": "success",
            "accion": accion,
            "etiqueta_real": label,
            "categoria": categoria,
            "patrones_totales": len(self.vector_bank._patterns)
        }
