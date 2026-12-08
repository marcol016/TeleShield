import os
from typing import Dict, Any, Optional


class TransformerClassifier:
    """
    Clasificador binario de phishing basado en un modelo DistilBERT fine-tuneado.

    Carga de forma perezosa el checkpoint local (por defecto ./checkpoint-75) y
    devuelve la probabilidad de que el texto sea phishing (LABEL_1). Si las
    dependencias pesadas (torch / transformers) o el checkpoint no están
    disponibles, el clasificador queda desactivado de forma transparente y el
    motor principal sigue funcionando con heurísticas + similitud semántica.
    """

    def __init__(
        self,
        model_dir: Optional[str] = None,
        device: str = "cpu",
        max_length: int = 256,
        enabled: bool = True,
    ):
        self.enabled = enabled
        self.device_name = device
        self.max_length = max_length
        self.model_dir = model_dir or os.path.join(
            os.path.dirname(__file__), "..", "checkpoint-75"
        )
        self.model_dir = os.path.abspath(self.model_dir)
        self._tokenizer = None
        self._model = None
        self._torch = None
        self._init_attempted = False
        self._available = False
        self._labels: Dict[int, str] = {}

    def _lazy_init(self) -> None:
        if self._init_attempted:
            return
        self._init_attempted = True

        if not self.enabled:
            return

        if not os.path.isdir(self.model_dir):
            print("[WARN] Clasificador: no se encontro el checkpoint en %s. Se omite el modelo DistilBERT." % self.model_dir)
            return

        try:
            import torch
            from transformers import AutoTokenizer, AutoModelForSequenceClassification
        except Exception as exc:
            print("[WARN] Clasificador: torch/transformers no disponibles (%s). Usando solo heuristicas." % exc)
            return

        try:
            self._tokenizer = AutoTokenizer.from_pretrained(self.model_dir)
            self._model = AutoModelForSequenceClassification.from_pretrained(self.model_dir)
            self._model.to(self.device_name)
            self._model.eval()
            self._torch = torch
            self._labels = {
                int(k): str(v) for k, v in getattr(self._model.config, "id2label", {}).items()
            }
            self._available = True
            print("[OK] Clasificador DistilBERT cargado desde %s" % self.model_dir)
        except Exception as exc:
            print("[WARN] Clasificador: error cargando el modelo (%s). Usando solo heuristicas." % exc)
            self._available = False

    @property
    def available(self) -> bool:
        self._lazy_init()
        return self._available

    def predict(self, text: str) -> Dict[str, Any]:
        """Devuelve {disponible, phishing_prob, label, scores} para un texto."""
        self._lazy_init()
        if not self._available or not text.strip():
            return {"disponible": False, "phishing_prob": 0.0, "label": "LABEL_0", "scores": []}

        try:
            inputs = self._tokenizer(
                text,
                return_tensors="pt",
                truncation=True,
                max_length=self.max_length,
            )
            inputs = {k: v.to(self.device_name) for k, v in inputs.items()}
            with self._torch.no_grad():
                logits = self._model(**inputs).logits
            probs = self._torch.softmax(logits, dim=-1)[0].cpu().tolist()

            phishing_prob = float(probs[1]) if len(probs) > 1 else float(probs[0])
            label_idx = max(range(len(probs)), key=lambda i: probs[i])
            label = self._labels.get(label_idx, f"LABEL_{label_idx}")

            return {
                "disponible": True,
                "phishing_prob": round(phishing_prob, 4),
                "label": label,
                "scores": [round(float(p), 4) for p in probs],
            }
        except Exception as exc:
            print("[WARN] Clasificador: error en inferencia (%s)." % exc)
            return {"disponible": False, "phishing_prob": 0.0, "label": "LABEL_0", "scores": []}
