from typing import List, Dict, Any, Tuple, Optional
from model.embeddings import SemanticEmbedder
from storage.base import BaseStorage

# Patrones iniciales (Semillas) de ataques comunes de Spear Phishing en mensajería
SEED_PATTERNS = [
    {
        "categoria": "suplantacion_gerencia_ceo",
        "texto": "Hola, soy el director general. Estoy en una reunión urgente y necesito que realices una transferencia confidencial inmediatamente.",
        "label": 1
    },
    {
        "categoria": "suplantacion_soporte_it",
        "texto": "Soporte Técnico Informático: Su cuenta corporativa expira hoy. Haga clic en el enlace para verificar sus credenciales de acceso.",
        "label": 1
    },
    {
        "categoria": "fraude_bancario_token",
        "texto": "Alerta Banco: Detectamos un acceso sospechoso a su cuenta. Ingrese al enlace y digite su código de verificación o token para no bloquear la tarjeta.",
        "label": 1
    },
    {
        "categoria": "suplantacion_rrhh_nomina",
        "texto": "Recursos Humanos: Hubo un error en el pago de su nómina. Descargue el comprobante adjunto y confirme sus datos bancarios para recibir el depósito.",
        "label": 1
    },
    {
        "categoria": "robo_cuenta_whatsapp_telegram",
        "texto": "WhatsApp soporte: Le hemos enviado un código SMS de 6 dígitos por error. Reenvíemelo urgente para proteger su número de teléfono.",
        "label": 1
    },
    {
        "categoria": "factura_falsa_proveedor",
        "texto": "Estimado cliente, adjuntamos la factura vencida con cobro judicial. Por favor abra el archivo o ingrese al link para pagar hoy mismo.",
        "label": 1
    },
    {
        "categoria": "premio_sorteo_falso",
        "texto": "Felicidades! Ha sido seleccionado ganador de un bono especial. Acceda al enlace para reclamar su premio antes de que expire.",
        "label": 1
    }
]

class VectorBank:
    """Banco de patrones vectoriales para detección de spear phishing por similitud semántica."""

    def __init__(self, embedder: SemanticEmbedder, storage: Optional[BaseStorage] = None):
        self.embedder = embedder
        self.storage = storage
        self._patterns: List[Dict[str, Any]] = []
        self._init_patterns()

    def _init_patterns(self):
        """Carga los patrones guardados en almacenamiento o inicializa las semillas."""
        if self.storage:
            stored = self.storage.get_patterns()
            if stored:
                self._patterns = stored
                return

        # Si no hay patrones en storage, embebemos las semillas
        for seed in SEED_PATTERNS:
            vec = self.embedder.embed(seed["texto"])
            item = {
                "texto": seed["texto"],
                "categoria": seed["categoria"],
                "label": seed["label"],
                "embedding": vec
            }
            self._patterns.append(item)
            if self.storage:
                self.storage.add_pattern(seed["texto"], seed["categoria"], vec, seed["label"])

    def add_pattern(self, text: str, category: str = "nuevo_patron", label: int = 1):
        """Añade un nuevo patrón al banco de vectores en tiempo real (Active Learning)."""
        vec = self.embedder.embed(text)
        item = {
            "texto": text,
            "categoria": category,
            "label": label,
            "embedding": vec
        }
        self._patterns.append(item)
        if self.storage:
            self.storage.add_pattern(text, category, vec, label)

    def find_most_similar(self, query_text_or_vec) -> Tuple[float, Optional[str], Optional[str]]:
        """
        Busca el patrón delictivo más cercano semánticamente.
        
        Retorna:
            Tuple[max_similarity, matched_category, matched_reference_text]
        """
        if not self._patterns:
            return 0.0, None, None

        if isinstance(query_text_or_vec, str):
            query_vec = self.embedder.embed(query_text_or_vec)
        else:
            query_vec = query_text_or_vec

        best_score = 0.0
        best_category = None
        best_ref = None

        for item in self._patterns:
            # Solo comparamos contra patrones maliciosos (label == 1)
            if item.get("label", 1) != 1:
                continue

            sim = self.embedder.cosine_similarity(query_vec, item["embedding"])
            if sim > best_score:
                best_score = sim
                best_category = item.get("categoria", "phishing_detectado")
                best_ref = item.get("texto", "")

        return round(best_score, 4), best_category, best_ref
