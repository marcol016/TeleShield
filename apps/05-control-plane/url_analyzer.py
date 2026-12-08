import asyncio
import base64
import os
import re
from typing import Any, Dict, List
from urllib.parse import urlparse

import httpx

SUSPICIOUS_TLDS = {
    ".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".click",
    ".work", ".zip", ".mov", ".icu", ".rest", ".fit", ".buzz",
}

INTERNAL_TLDS = {
    ".local", ".test", ".internal", ".invalid", ".localhost", ".example",
    ".lan", ".home",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "cutt.ly", "rb.gy", "shorturl.at", "tiny.cc",
}

PHISHING_KEYWORDS = {
    "login", "signin", "verify", "update", "secure", "account",
    "banking", "password", "token", "confirm", "wallet", "auth",
    "suspend", "bloqueo", "verificar", "clave", "factura", "premio",
    "ganador", "sorteo", "reclama", "gratis", "activacion", "codigo",
    "recompensa", "premiado",
}

IP_HOST_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def evaluate_url_heuristics(url: str) -> Dict[str, Any]:
    """Evalúa heurísticamente una URL en busca de señales típicas de phishing."""
    parsed = urlparse(url if "://" in url else f"http://{url}")
    host = (parsed.hostname or "").lower()
    path_query = f"{parsed.path or ''} {parsed.query or ''}".lower()

    score = 0.0
    indicators: List[str] = []

    if not host:
        return {"url": url, "score": 0.0, "indicators": [], "veredicto": "LIMPIO"}

    if IP_HOST_RE.match(host):
        score += 0.45
        indicators.append("ip_literal_en_url")

    if "xn--" in host:
        score += 0.35
        indicators.append("dominio_punycode")

    if "@" in url:
        score += 0.40
        indicators.append("arroba_en_url")

    if host in URL_SHORTENERS:
        score += 0.25
        indicators.append("acortador_url")

    if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
        score += 0.25
        indicators.append("tld_sospechoso")

    if any(host.endswith(tld) for tld in INTERNAL_TLDS):
        score += 0.30
        indicators.append("tld_interno")

    if host.count(".") >= 3:
        score += 0.15
        indicators.append("exceso_subdominios")

    if parsed.scheme == "http":
        score += 0.10
        indicators.append("sin_https")

    matched_kw = [kw for kw in PHISHING_KEYWORDS if kw in host or kw in path_query]
    if matched_kw:
        score += min(0.35, 0.15 * len(matched_kw))
        indicators.append("palabras_clave_phishing")

    score = round(min(1.0, score), 2)
    veredicto = "PELIGROSO" if score >= 0.65 else ("SOSPECHOSO" if score >= 0.35 else "LIMPIO")

    return {
        "url": url,
        "host": host,
        "score": score,
        "indicators": indicators,
        "veredicto": veredicto,
    }


def _vt_stats_from_attributes(attributes: Dict[str, Any]) -> Dict[str, Any]:
    stats = (
        attributes.get("last_analysis_stats")
        or attributes.get("stats")
        or {}
    )
    return {
        "vt_malicious": int(stats.get("malicious", 0)),
        "vt_suspicious": int(stats.get("suspicious", 0)),
        "vt_harmless": int(stats.get("harmless", 0)),
        "vt_undetected": int(stats.get("undetected", 0)),
    }


async def check_virustotal_url(url: str, api_key: str, allow_submit: bool = False) -> Dict[str, Any]:
    """
    Consulta reputación en VirusTotal v3.
    - Primero intenta leer un análisis existente (rápido).
    - Si no existe y allow_submit=True, envía la URL y hace polling breve.
    """
    if not api_key:
        return {}
    url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    headers = {"x-apikey": api_key}
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.get(f"https://www.virustotal.com/api/v3/urls/{url_id}", headers=headers)
            if resp.status_code == 200:
                attrs = resp.json().get("data", {}).get("attributes", {})
                return _vt_stats_from_attributes(attrs)

            if not allow_submit:
                return {}

            sub = await client.post(
                "https://www.virustotal.com/api/v3/urls",
                headers=headers,
                data={"url": url},
            )
            if sub.status_code not in (200, 201, 409):
                return {}
            analysis_id = sub.json().get("data", {}).get("id")
            if not analysis_id:
                return {}

            for _ in range(4):
                await asyncio.sleep(3)
                a = await client.get(
                    f"https://www.virustotal.com/api/v3/analyses/{analysis_id}",
                    headers=headers,
                )
                if a.status_code == 200:
                    data = a.json().get("data", {})
                    attrs = data.get("attributes", {})
                    if attrs.get("status") == "completed":
                        return _vt_stats_from_attributes(attrs)
    except Exception:
        pass
    return {}


async def check_urlscan(url: str, api_key: str) -> Dict[str, Any]:
    """Envía una URL a urlscan.io (modo privado) para escaneo asíncrono opcional."""
    if not api_key:
        return {}
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.post(
                "https://urlscan.io/api/v1/scan/",
                headers={"Content-Type": "application/json", "API-Key": api_key},
                json={"url": url, "visibility": "private"},
            )
            if resp.status_code in (200, 201):
                data = resp.json()
                return {
                    "urlscan_scan_id": data.get("uuid"),
                    "urlscan_result": data.get("api"),
                }
    except Exception:
        pass
    return {}


async def analyze_urls(links: List[str]) -> Dict[str, Any]:
    """Analiza una lista de URLs combinando heurísticas locales y reputación opcional."""
    vt_key = os.getenv("VT_API_KEY", "").strip()
    urlscan_key = os.getenv("URLSCAN_API_KEY", "").strip()
    results: List[Dict[str, Any]] = []
    max_score = 0.0
    all_indicators: List[str] = []

    for idx, link in enumerate(links[:5]):
        item = evaluate_url_heuristics(link)
        if vt_key:
            # Solo el primer enlace puede disparar un escaneo nuevo (evita latencia alta).
            vt_info = await check_virustotal_url(link, vt_key, allow_submit=(idx == 0))
            if vt_info:
                item.update(vt_info)
                if vt_info.get("vt_malicious", 0) > 0:
                    item["score"] = max(item["score"], 0.9)
                    item["indicators"].append("virustotal_malicioso")
                    item["veredicto"] = "PELIGROSO"
        if urlscan_key:
            us_info = await check_urlscan(link, urlscan_key)
            if us_info:
                item.update(us_info)
                item["indicators"].append("urlscan_enviado")
        max_score = max(max_score, item["score"])
        for ind in item["indicators"]:
            if ind not in all_indicators:
                all_indicators.append(ind)
        results.append(item)

    return {
        "max_score": round(max_score, 2),
        "indicators": all_indicators,
        "details": results,
    }
