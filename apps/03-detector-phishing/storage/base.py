from abc import ABC, abstractmethod
from typing import Tuple, Optional, Dict, Any, List

class BaseStorage(ABC):
    """Interfaz abstracta para el almacenamiento y persistencia del detector."""

    @abstractmethod
    def check_memory(self, hash_str: str) -> Tuple[bool, float]:
        """Verifica si un mensaje idéntico ya fue analizado previamente."""
        pass

    @abstractmethod
    def save_analysis(
        self,
        hash_str: str,
        texto: str,
        resultado: Dict[str, Any],
        cliente_id: Optional[str] = None,
        mensaje_id: Optional[int] = None,
        idioma: str = "es"
    ) -> None:
        """Guarda o actualiza el registro de un análisis realizado."""
        pass

    @abstractmethod
    def add_pattern(
        self,
        texto: str,
        categoria: str,
        embedding: List[float],
        label: int = 1
    ) -> None:
        """Añade un patrón delictivo o benigno al banco de vectores."""
        pass

    @abstractmethod
    def get_patterns(self) -> List[Dict[str, Any]]:
        """Obtiene todos los vectores de patrones cargados."""
        pass

    @abstractmethod
    def save_feedback(
        self,
        texto: str,
        etiqueta_real: int,
        categoria: str = "reportado",
        reportado_por: str = "usuario",
        mensaje_id: Optional[int] = None
    ) -> None:
        """Registra la validación manual de un usuario (Active Learning)."""
        pass

    @abstractmethod
    def get_training_samples(self) -> List[Dict[str, Any]]:
        """Recupera ejemplos etiquetados para reentrenamiento."""
        pass
