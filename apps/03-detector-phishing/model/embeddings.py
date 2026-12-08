import hashlib
import math
import os
from typing import List


class SemanticEmbedder:
    """
    Extractor de embeddings semánticos ligero y determinista.
    Usa vectores deterministas por n-gramas/palabras (sin descargas pesadas) por defecto,
    y soporta sentence-transformers si USE_TRANSFORMERS=true está habilitado.
    """

    def __init__(
        self,
        model_name: str = "sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2",
        device: str = "cpu",
    ):
        self.model_name = model_name
        self.device = device
        self._model = None
        self._tokenizer = None
        self._use_sentence_transformers = False
        self._initialized = False

    def _lazy_init(self):
        if self._initialized:
            return

        use_transformers = os.getenv("USE_TRANSFORMERS", "false").lower() in ("1", "true", "yes")
        if not use_transformers:
            self._initialized = False
            return

        try:
            from sentence_transformers import SentenceTransformer
            self._model = SentenceTransformer(self.model_name, device=self.device)
            self._use_sentence_transformers = True
            self._initialized = True
            return
        except Exception:
            pass

        try:
            import torch
            from transformers import AutoModel, AutoTokenizer
            self._tokenizer = AutoTokenizer.from_pretrained(self.model_name)
            self._model = AutoModel.from_pretrained(self.model_name)
            self._model.to(self.device)
            self._model.eval()
            self._use_sentence_transformers = False
            self._initialized = True
        except Exception as exc:
            print(f"⚠️ Aviso: No se pudo cargar el modelo transformer ({exc}). Usando vectorizador ligero.")
            self._initialized = False

    def embed(self, text: str) -> List[float]:
        """Genera el vector semántico normalizado para un texto."""
        if not text:
            return [0.0] * 256

        self._lazy_init()

        if not self._initialized:
            return self._lightweight_embedding(text)

        if self._use_sentence_transformers:
            vec = self._model.encode(text, convert_to_numpy=True, normalize_embeddings=True)
            return vec.tolist()

        import torch
        inputs = self._tokenizer(text, padding=True, truncation=True, max_length=128, return_tensors="pt")
        inputs = {k: v.to(self.device) for k, v in inputs.items()}
        with torch.no_grad():
            outputs = self._model(**inputs)
            token_embeddings = outputs[0]
            attention_mask = inputs["attention_mask"].unsqueeze(-1).expand(token_embeddings.size()).float()
            sum_embeddings = torch.sum(token_embeddings * attention_mask, 1)
            sum_mask = torch.clamp(attention_mask.sum(1), min=1e-9)
            pooled = sum_embeddings / sum_mask
            normalized = torch.nn.functional.normalize(pooled, p=2, dim=1)
            return normalized[0].cpu().numpy().tolist()

    @staticmethod
    def cosine_similarity(vec_a: List[float], vec_b: List[float]) -> float:
        """Calcula la similitud de coseno entre dos vectores normalizados."""
        if not vec_a or not vec_b or len(vec_a) != len(vec_b):
            return 0.0
        dot_product = sum(a * b for a, b in zip(vec_a, vec_b))
        return max(0.0, min(1.0, float(dot_product)))

    def _lightweight_embedding(self, text: str, dim: int = 256) -> List[float]:
        """Vectorizador determinista por palabras y trigramas usando SHA-256 (sin dependencias pesadas)."""
        vec = [0.0] * dim
        normalized = text.lower().strip()
        tokens = normalized.split()

        features = list(tokens)
        for token in tokens:
            if len(token) >= 3:
                for i in range(len(token) - 2):
                    features.append(token[i : i + 3])

        for feat in features:
            digest = hashlib.sha256(feat.encode("utf-8")).digest()
            idx = int.from_bytes(digest[:4], "big") % dim
            sign = 1.0 if (digest[4] & 1) == 0 else -1.0
            vec[idx] += sign

        norm = math.sqrt(sum(x * x for x in vec)) or 1.0
        return [x / norm for x in vec]
