import hashlib
import re
import unicodedata


def clean_text(text: str) -> str:
    """
    Limpia y normaliza el texto para el análisis:
    1. Convierte a minúsculas.
    2. Reemplaza URLs por el token [url].
    3. Normaliza acentos y caracteres especiales.
    4. Elimina símbolos manteniendo letras, espacios y [url].
    """
    if not text:
        return ""

    text = text.lower()
    text = re.sub(r"http\S+|www\S+|https\S+", "[url]", text, flags=re.MULTILINE)
    text = unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode("utf-8", "ignore")
    text = re.sub(r"[^a-z0-9\s\[\]]", " ", text)
    text = " ".join(text.split())
    return text.strip()


def compute_hash(text: str) -> str:
    """Calcula un hash SHA-256 determinista del texto normalizado."""
    return hashlib.sha256((text or "").encode("utf-8")).hexdigest()


def detect_language(text: str) -> str:
    """Detecta el idioma principal del texto con fallback seguro a 'es'."""
    if not text or len(text.strip()) < 4:
        return "es"
    try:
        from langdetect import detect
        return detect(text)
    except Exception:
        return "es"
