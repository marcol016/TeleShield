from typing import Tuple, Optional, Dict, Any, List
from storage.base import BaseStorage

class MemoryStorage(BaseStorage):
    """Almacenamiento volátil en memoria RAM (Zero dependencies, ideal para pruebas y standalone efímero)."""

    def __init__(self):
        self._memory_cache: Dict[str, float] = {}
        self._analysis_log: List[Dict[str, Any]] = []
        self._patterns: List[Dict[str, Any]] = []
        self._feedback: List[Dict[str, Any]] = []

    def check_memory(self, hash_str: str) -> Tuple[bool, float]:
        if hash_str in self._memory_cache:
            return True, self._memory_cache[hash_str]
        return False, 0.0

    def save_analysis(
        self,
        hash_str: str,
        texto: str,
        resultado: Dict[str, Any],
        cliente_id: Optional[str] = None,
        mensaje_id: Optional[int] = None,
        idioma: str = "es"
    ) -> None:
        self._memory_cache[hash_str] = float(resultado.get("riesgo", 0.0))
        self._analysis_log.append({
            "hash": hash_str,
            "texto": texto,
            "resultado": resultado,
            "cliente_id": cliente_id,
            "mensaje_id": mensaje_id,
            "idioma": idioma
        })

    def add_pattern(
        self,
        texto: str,
        categoria: str,
        embedding: List[float],
        label: int = 1
    ) -> None:
        self._patterns.append({
            "texto": texto,
            "categoria": categoria,
            "embedding": embedding,
            "label": label
        })

    def get_patterns(self) -> List[Dict[str, Any]]:
        return list(self._patterns)

    def save_feedback(
        self,
        texto: str,
        etiqueta_real: int,
        categoria: str = "reportado",
        reportado_por: str = "usuario",
        mensaje_id: Optional[int] = None
    ) -> None:
        self._feedback.append({
            "texto": texto,
            "etiqueta_real": etiqueta_real,
            "categoria": categoria,
            "reportado_por": reportado_por,
            "mensaje_id": mensaje_id
        })

    def get_training_samples(self) -> List[Dict[str, Any]]:
        return list(self._feedback)
