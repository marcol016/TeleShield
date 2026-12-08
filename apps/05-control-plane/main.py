import asyncio
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import httpx
import uvicorn
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from url_analyzer import analyze_urls
import db

load_dotenv()

APP_DIR = Path(__file__).resolve().parent
ROOT_DIR = APP_DIR.parents[1] if len(APP_DIR.parents) > 1 else APP_DIR

STATIC_DIR = Path(os.getenv("STATIC_DIR", str(ROOT_DIR / "web" / "stacpp" / "static")))
DATA_DIR = Path(os.getenv("DATA_DIR", str(APP_DIR / "data")))
STATE_FILE = DATA_DIR / "control_plane_state.json"
DB_FILE = DATA_DIR / "teleshield.db"
DATA_DIR.mkdir(parents=True, exist_ok=True)
db.init_db(DB_FILE, STATE_FILE)

# Microservicios que este plano de control supervisa
GESTOR_URL = os.getenv("GESTOR_URL", "http://127.0.0.1:8000").rstrip("/")
ANALIZADOR_URL = os.getenv("ANALIZADOR_URL", "http://127.0.0.1:8001").rstrip("/")
DETECTOR_URL = os.getenv("DETECTOR_URL", "http://127.0.0.1:8002").rstrip("/")

SECRET_KEY = (os.getenv("APP_SECRET") or os.getenv("SECRET_TOKEN_N8N") or "").encode()
if not SECRET_KEY:
    SECRET_KEY = secrets.token_hex(32).encode()
    print("[WARN] APP_SECRET no definido: usando clave efimera (las sesiones se invalidan al reiniciar)")
ADMIN_EMAIL = os.getenv("ADMIN_EMAIL", "admin@teleshield.local")
ADMIN_PASSWORD = (os.getenv("ADMIN_PASSWORD") or "").strip()
INTERNAL_API_TOKEN = (os.getenv("INTERNAL_API_TOKEN") or os.getenv("SECRET_TOKEN_N8N") or "").strip()
PBKDF2_ITERACIONES = 200_000

TELEGRAM_BOT_TOKEN = (os.getenv("TELEGRAM_BOT_TOKEN") or "").strip()
ALERT_CHAT_ID = os.getenv("ALERT_CHAT_ID", "").strip()
RISK_DELETE_THRESHOLD = float(os.getenv("RISK_DELETE_THRESHOLD", "0.65"))
LIMITE_PESO_MB = int(os.getenv("LIMITE_PESO_MB", "20"))

VERSION = os.getenv("APP_VERSION", "2.1.0")
GITHUB_REPO = os.getenv("GITHUB_REPO", "marcol016/TeleShield")
EXTENSIONES_PROHIBIDAS = {
    ".exe", ".msi", ".bat", ".sh", ".py", ".js", ".vbs",
    ".scr", ".cmd", ".jar", ".ps1", ".elf", ".bin", ".com",
}

state_lock = None


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), PBKDF2_ITERACIONES)
    return f"pbkdf2_sha256${PBKDF2_ITERACIONES}${salt}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    if not stored:
        return False
    if stored.startswith("pbkdf2_sha256$"):
        try:
            _, iteraciones, salt, digest = stored.split("$", 3)
            calc = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), int(iteraciones))
            return hmac.compare_digest(calc.hex(), digest)
        except (TypeError, ValueError):
            return False
    legacy = hashlib.sha256(password.encode()).hexdigest()
    return hmac.compare_digest(legacy, stored)


def needs_rehash(stored: str) -> bool:
    return not stored.startswith("pbkdf2_sha256$")


_DEFAULT_ADMIN = {}
if ADMIN_PASSWORD:
    _DEFAULT_ADMIN[ADMIN_EMAIL] = {
        "email": ADMIN_EMAIL,
        "password_hash": hash_password(ADMIN_PASSWORD),
        "creado": datetime.now(timezone.utc).isoformat(),
    }
else:
    print("[WARN] ADMIN_PASSWORD no definido: no se creara administrador inicial")


# ==============================================================================
# ESTADO PERSISTENTE LOCAL (SQLITE)
# ==============================================================================

def _default_state() -> Dict[str, Any]:
    return {
        "usuarios_locales": {},
        "administradores": dict(_DEFAULT_ADMIN),
        "usuarios_telegram": {},
        "eventos": [],
    }


def load_state() -> Dict[str, Any]:
    try:
        data = db.load_state()
    except Exception:
        data = {}
    if not data:
        state = _default_state()
        save_state(state)
        return state
    for key, default_val in _default_state().items():
        data.setdefault(key, default_val)
    if not data["administradores"]:
        data["administradores"] = _default_state()["administradores"]
    return data


def save_state(state: Dict[str, Any]) -> None:
    db.save_state(state)


# ==============================================================================
# AUTENTICACIÓN POR TOKENS HMAC + COOKIE
# ==============================================================================

def crear_token(email: str, role: str) -> str:
    payload = {"email": email, "role": role, "exp": time.time() + 86400 * 7}
    payload_b64 = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode()
    signature = hmac.new(SECRET_KEY, payload_b64.encode(), hashlib.sha256).hexdigest()
    return f"{payload_b64}.{signature}"


def verificar_token(token: str) -> Optional[Dict[str, Any]]:
    if not token or "." not in token:
        return None
    try:
        payload_b64, signature = token.split(".", 1)
        expected_sig = hmac.new(SECRET_KEY, payload_b64.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(signature, expected_sig):
            return None
        payload = json.loads(base64.urlsafe_b64decode(payload_b64.encode()).decode())
        if payload.get("exp", 0) < time.time():
            return None
        return payload
    except Exception:
        return None


def obtener_sesion(request: Request) -> Optional[Dict[str, Any]]:
    token = request.cookies.get("session_token")
    if not token:
        auth_header = request.headers.get("Authorization")
        if auth_header and auth_header.startswith("Bearer "):
            token = auth_header.split(" ", 1)[1]
    return verificar_token(token) if token else None


def extraer_links(texto: str) -> List[str]:
    if not texto:
        return []
    encontrados = re.findall(r"\[[^\]]*\]\((https?://[^)\s]+)\)", texto)
    if not encontrados:
        encontrados = re.findall(r"https?://[^\s\]\)]+", texto)
    limpios: List[str] = []
    for url in encontrados:
        url = url.rstrip(".,;:!?)]}\"'")
        if url and url not in limpios:
            limpios.append(url)
    return limpios


def resolver_cliente_id(state: Dict[str, Any], auth_user_id: Optional[int], cliente_id: Optional[str]) -> Optional[str]:
    if cliente_id:
        return cliente_id
    if auth_user_id is None:
        return cliente_id
    rec = (state.get("usuarios_telegram") or {}).get(str(auth_user_id)) or {}
    return rec.get("email") or cliente_id


def _cookie_response(request: Request, content: Dict[str, Any], token: str) -> JSONResponse:
    forwarded = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
    secure = request.url.scheme == "https" or forwarded == "https"
    response = JSONResponse(content=content)
    response.set_cookie(
        key="session_token",
        value=token,
        httponly=True,
        max_age=86400 * 7,
        samesite="lax",
        secure=secure,
    )
    return response


async def require_internal_token(request: Request) -> None:
    if not INTERNAL_API_TOKEN:
        return
    token = request.headers.get("X-Internal-Token", "")
    if not hmac.compare_digest(token, INTERNAL_API_TOKEN):
        raise HTTPException(status_code=403, detail="Token interno requerido")


# ==============================================================================
# LLAMADAS A LOS MICROSERVICIOS
# ==============================================================================

async def call_detector(texto: str, cliente_id: Optional[str], mensaje_id: int) -> Dict[str, Any]:
    if not texto.strip():
        return {"clasificacion": "legit", "riesgo": 0.0, "ia_clase": "LABEL_0", "indicadores": [], "recurrente": False}
    try:
        async with httpx.AsyncClient(timeout=20.0) as client:
            resp = await client.post(
                f"{DETECTOR_URL}/analyze",
                json={"mensaje": texto, "cliente_id": cliente_id, "mensaje_id": mensaje_id},
            )
            if resp.status_code == 200:
                return resp.json()
    except Exception as exc:
        print(f"[WARN] Error llamando a 03-detector-phishing: {exc}")
    return {"clasificacion": "legit", "riesgo": 0.0, "ia_clase": "ERROR_FALLBACK", "indicadores": [], "recurrente": False}


async def call_detector_feedback(texto: str, etiqueta: int, categoria: str, reportado_por: str, mensaje_id: Optional[int]) -> Dict[str, Any]:
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(
                f"{DETECTOR_URL}/feedback",
                json={
                    "texto": texto,
                    "etiqueta_real": etiqueta,
                    "categoria": categoria,
                    "reportado_por": reportado_por,
                    "mensaje_id": mensaje_id,
                },
            )
            if resp.status_code == 200:
                return resp.json()
    except Exception as exc:
        print(f"[WARN] Error enviando feedback a 03-detector-phishing: {exc}")
    return {"status": "error", "msg": "No se pudo contactar al detector"}


async def call_analizador(file_bytes: bytes, filename: str, mensaje_id: int) -> Dict[str, Any]:
    try:
        async with httpx.AsyncClient(timeout=30.0) as client:
            files = {"data": (filename, file_bytes, "application/octet-stream")}
            resp = await client.post(f"{ANALIZADOR_URL}/upload/", files=files, data={"mensaje_id": str(mensaje_id)})
            if resp.status_code == 200:
                return resp.json()
    except Exception as exc:
        print(f"[WARN] Error llamando a 02-analizador-adjuntos: {exc}")
    return {"status": "error", "analysis": {"veredicto": "LIMPIO", "archivo_score": 0.0}}


async def call_gestor_delete(auth_user_id: int, chat_id: int, message_id: int, reason: str) -> Dict[str, Any]:
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.post(
                f"{GESTOR_URL}/api/borrar_mensaje",
                json={"auth_user_id": auth_user_id, "chat_id": chat_id, "message_id": message_id, "motivo": reason},
            )
            if resp.status_code == 200:
                return resp.json()
    except Exception as exc:
        print(f"[WARN] Error solicitando borrado en 01-gestor-mensajes: {exc}")
    return {"status": "error", "msg": "No se pudo contactar al gestor"}


async def gestor_solicitar_codigo(phone: str) -> Dict[str, Any]:
    try:
        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.post(f"{GESTOR_URL}/internal/telegram/solicitar_codigo", json={"phone": phone})
            if resp.status_code == 200:
                return resp.json()
    except Exception as exc:
        print(f"[WARN] Error solicitando código Telegram: {exc}")
    return {"status": "error", "msg": "No se pudo contactar al gestor de Telegram"}


async def gestor_verificar(phone: str, code: str, password: str, email: str = "") -> Dict[str, Any]:
    try:
        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.post(
                f"{GESTOR_URL}/internal/telegram/verificar",
                json={"phone": phone, "code": code, "password": password, "email": email},
            )
            if resp.status_code == 200:
                return resp.json()
    except Exception as exc:
        print(f"[WARN] Error verificando Telegram: {exc}")
    return {"status": "error", "msg": "No se pudo contactar al gestor de Telegram"}


async def gestor_usuarios() -> List[Dict[str, Any]]:
    try:
        async with httpx.AsyncClient(timeout=6.0) as client:
            resp = await client.get(f"{GESTOR_URL}/internal/telegram/usuarios")
            if resp.status_code == 200:
                return resp.json().get("usuarios", [])
    except Exception:
        pass
    return []


async def send_telegram_bot_alert(text: str) -> None:
    if not TELEGRAM_BOT_TOKEN or not ALERT_CHAT_ID or ":" not in TELEGRAM_BOT_TOKEN:
        return
    try:
        async with httpx.AsyncClient(timeout=6.0) as client:
            await client.post(
                f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage",
                json={"chat_id": ALERT_CHAT_ID, "text": text},
            )
    except Exception:
        pass


_CAPTCHA_STRONG = re.compile(r"(captcha|anti-?\s?bots?|bot\s+de\s+seguridad)", re.I)
_CAPTCHA_EXPULSION = re.compile(r"(expulsad[oa]|ser[aá]s\s+eliminado|eliminado\s+autom[aá]tic)", re.I)
_CAPTCHA_VERIFICA = re.compile(r"(verificaci[oó]n|verificar)", re.I)

_PREMIO_RECOMPENSA = re.compile(
    r"(felicit(?:aciones|ades)|has\s+sido\s+seleccionad|seleccionad[oa]|ganador|premio|premiad|recompensa|sorteo|gratis|gratuit[oa]|regalo|obsequio)",
    re.I,
)
_PREMIO_RECLAMA = re.compile(
    r"(reclama|reclamar|canjear|activaci[oó]n|c[oó]digo|ingresa\s+con\s+tu\s+cuenta|inicia\s+sesi[oó]n|accede\s+con|confirma\s+tu)",
    re.I,
)
_PREMIO_URGENCIA = re.compile(
    r"(por\s+tiempo\s+limitado|solo\s+por\s+hoy|últim[oa]s?\s+\d+|antes\s+de\s+que|expira|vence|queda\s+poco)",
    re.I,
)

_BLOQUEO_CUENTA = re.compile(
    r"(bloqueo|bloquead|congelad|suspendid|intentos\s+fallidos|cierre\s+permanente|desactivad|desde\s+un\s+dispositivo\s+desconocido|acceso\s+no\s+autorizado)",
    re.I,
)
_BLOQUEO_CONFIRMA = re.compile(
    r"(confirm[aá]\s+(?:su|tu)\s+identidad|confirme\s+su\s+identidad|desbloque|reactiv|recuper[aá]\s+su\s+cuenta|verific[aá]\s+su\s+cuenta|valide\s+su\s+cuenta|restablecer\s+su\s+acceso)",
    re.I,
)


def patron_captcha_falso(texto: str, links: List[str]) -> bool:
    if not texto or not links:
        return False
    if _CAPTCHA_STRONG.search(texto):
        return True
    return bool(_CAPTCHA_EXPULSION.search(texto) and _CAPTCHA_VERIFICA.search(texto))


def patron_premio_falso(texto: str, links: List[str]) -> bool:
    """Detecta estafas de premio/sorteo/recompensa que piden reclamar un código."""
    if not texto or not links:
        return False
    if not _PREMIO_RECOMPENSA.search(texto):
        return False
    return bool(_PREMIO_RECLAMA.search(texto) or _PREMIO_URGENCIA.search(texto))


def patron_bloqueo_cuenta(texto: str, links: List[str]) -> bool:
    """Detecta phishing de bloqueo/suspensión de cuenta que pide confirmar identidad."""
    if not texto or not links:
        return False
    return bool(_BLOQUEO_CUENTA.search(texto) and _BLOQUEO_CONFIRMA.search(texto))


def combine_verdict(nlp_risk: float, url_risk: float, file_risk: float) -> Dict[str, Any]:
    combined = max(nlp_risk, url_risk, file_risk)
    if nlp_risk >= 0.4 and url_risk >= 0.35:
        combined = max(combined, min(1.0, round(0.55 * nlp_risk + 0.45 * url_risk + 0.15, 2)))
    combined = round(min(1.0, max(0.0, combined)), 2)
    if combined >= RISK_DELETE_THRESHOLD:
        veredicto = "PELIGROSO"
    elif combined >= 0.40:
        veredicto = "SOSPECHOSO"
    else:
        veredicto = "LIMPIO"
    return {"riesgo_final": combined, "veredicto_final": veredicto}


def _guardar_evento(event: Dict[str, Any]) -> None:
    state = load_state()
    state["eventos"].insert(0, event)
    state["eventos"] = state["eventos"][:500]
    save_state(state)
    _broadcast_evento(event)


# ==============================================================================
# FLUJO EN TIEMPO REAL (SSE)
# ==============================================================================

_sse_subscribers: set = set()


def _broadcast_evento(event: Dict[str, Any]) -> None:
    """Envía un evento a las conexiones SSE del mismo cliente (correo)."""
    email = (event.get("cliente_id") or "").lower()
    if not email:
        return
    for entry in list(_sse_subscribers):
        email_sub, queue = entry
        if email_sub == email:
            try:
                queue.put_nowait(event)
            except Exception:
                pass


def _eventos_usuario(state: Dict[str, Any], email: str) -> List[Dict[str, Any]]:
    email = (email or "").lower()
    return [e for e in state.get("eventos", []) if (e.get("cliente_id") or "").lower() == email]


# ==============================================================================
# MODELOS DE ENTRADA DEL WORKFLOW
# ==============================================================================

class TelegramWebhookPayload(BaseModel):
    auth_user_id: Optional[int] = None
    chat_id: Optional[int] = None
    message_id: int = 0
    username: Optional[str] = "desconocido"
    cliente_id: Optional[str] = None
    contenido_texto: str = ""
    has_links: Optional[bool] = None
    links: List[str] = Field(default_factory=list)
    auto_delete: bool = True


class AttachmentEventPayload(BaseModel):
    auth_user_id: Optional[int] = None
    chat_id: Optional[int] = None
    message_id: int = 0
    cliente_id: Optional[str] = None
    filename: str
    veredicto: str
    archivo_score: float = 0.0
    detalles: Optional[Dict[str, Any]] = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    print("[OK] 05-control-plane iniciando (login + workflow unificado)")
    load_state()
    yield
    print("[OK] 05-control-plane detenido")


app = FastAPI(title="TeleShield - Control Plane Unificado", version="3.0.0", lifespan=lifespan)
_allowed_origins = [o.strip() for o in os.getenv("CORS_ORIGINS", "").split(",") if o.strip()]
if _allowed_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=_allowed_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type", "Authorization", "X-Internal-Token"],
    )


# ==============================================================================
# SALUD Y AUTENTICACIÓN
# ==============================================================================

@app.get("/health")
async def health():
    return {
        "status": "ok",
        "service": "05-control-plane",
        "gestor": GESTOR_URL,
        "analizador": ANALIZADOR_URL,
        "detector": DETECTOR_URL,
    }


@app.get("/auth/me")
async def auth_me(request: Request):
    session = obtener_sesion(request)
    if not session:
        raise HTTPException(status_code=401, detail="Sesión no iniciada")
    return {"status": "ok", "email": session["email"], "role": session["role"]}


@app.get("/auth/setup_status")
async def setup_status():
    state = load_state()
    needs_setup = not state["administradores"] and not state["usuarios_locales"]
    return {"needs_setup": needs_setup}


@app.post("/auth/register_owner")
async def register_owner(request: Request):
    data = await request.json()
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    name = (data.get("name") or email.split("@")[0]).strip()

    if not email or "@" not in email or not password:
        raise HTTPException(status_code=400, detail="Nombre, correo y contraseña requeridos")
    if len(password) < 8:
        raise HTTPException(status_code=400, detail="La contraseña debe tener al menos 8 caracteres")

    state = load_state()
    if state["administradores"] or state["usuarios_locales"]:
        raise HTTPException(status_code=409, detail="Ya existe una cuenta de propietario")

    state["administradores"][email] = {
        "email": email,
        "nombre": name,
        "password_hash": hash_password(password),
        "creado": datetime.now(timezone.utc).isoformat(),
    }
    save_state(state)

    token = crear_token(email, "admin")
    return _cookie_response(
        request,
        {"status": "success", "email": email, "name": name, "role": "admin"},
        token,
    )


@app.post("/auth/local_login")
async def local_login(request: Request):
    data = await request.json()
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    name = (data.get("name") or email.split("@")[0]).strip()

    if not email or "@" not in email or not password:
        raise HTTPException(status_code=400, detail="Correo y contraseña requeridos")

    state = load_state()
    if not state["administradores"] and not state["usuarios_locales"]:
        raise HTTPException(status_code=409, detail="No hay cuenta creada. Registra al propietario.")

    if email in state["administradores"]:
        admin = state["administradores"][email]
        if not verify_password(password, admin.get("password_hash", "")):
            raise HTTPException(status_code=401, detail="Contraseña incorrecta")
        if needs_rehash(admin.get("password_hash", "")):
            admin["password_hash"] = hash_password(password)
            save_state(state)
        role = "admin"
    else:
        existing = state["usuarios_locales"].get(email)
        if not existing:
            raise HTTPException(status_code=401, detail="Credenciales incorrectas")
        if not verify_password(password, existing.get("password_hash", "")):
            raise HTTPException(status_code=401, detail="Contraseña incorrecta")
        if needs_rehash(existing.get("password_hash", "")):
            existing["password_hash"] = hash_password(password)
            save_state(state)
        name = existing.get("nombre", name)
        role = "user"

    token = crear_token(email, role)
    return _cookie_response(
        request,
        {"status": "success", "email": email, "name": name, "role": role},
        token,
    )


@app.post("/auth/admin_login")
async def admin_login(request: Request):
    data = await request.json()
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    if not email or not password:
        raise HTTPException(status_code=400, detail="Email y contraseña requeridos")

    state = load_state()
    admin = state["administradores"].get(email)
    if not admin or not verify_password(password, admin.get("password_hash", "")):
        raise HTTPException(status_code=401, detail="Credenciales de administrador incorrectas")
    if needs_rehash(admin.get("password_hash", "")):
        admin["password_hash"] = hash_password(password)
        save_state(state)

    token = crear_token(email, "admin")
    return _cookie_response(request, {"status": "success", "email": email, "role": "admin"}, token)


@app.post("/auth/google_login")
async def google_login(request: Request):
    data = await request.json()
    id_token = data.get("credential")
    if not id_token:
        raise HTTPException(status_code=400, detail="Token no proporcionado")

    client_id = os.getenv("GOOGLE_CLIENT_ID", "").strip()
    if not client_id:
        raise HTTPException(status_code=503, detail="Google login no configurado")

    google_data = None
    async with httpx.AsyncClient(timeout=6.0) as client:
        try:
            resp = await client.get(f"https://oauth2.googleapis.com/tokeninfo?id_token={id_token}")
            if resp.status_code == 200:
                payload = resp.json()
                if "email" in payload and payload.get("aud") == client_id:
                    google_data = payload
        except Exception:
            pass

    if not google_data:
        raise HTTPException(status_code=401, detail="Token de Google inválido")

    email = google_data["email"].lower()
    name = google_data.get("name", "")
    state = load_state()
    role = "admin" if email in state["administradores"] else "user"
    token = crear_token(email, role)
    return _cookie_response(
        request,
        {"status": "success", "email": email, "name": name, "role": role},
        token,
    )


@app.post("/auth/logout")
async def logout():
    response = JSONResponse(content={"status": "ok"})
    response.delete_cookie("session_token")
    return response


@app.post("/auth/check_user")
async def check_user(request: Request):
    data = await request.json()
    email = (data.get("email") or "").strip().lower()
    if not email:
        return {"telegram_linked": False}
    state = load_state()
    for user in state["usuarios_telegram"].values():
        if (user.get("email") or "").lower() == email and user.get("activo", True):
            return {"telegram_linked": True, "user": user.get("nombre")}
    return {"telegram_linked": False}


@app.post("/auth/solicitar_codigo")
async def solicitar_codigo(request: Request):
    data = await request.json()
    phone = (data.get("phone") or "").strip()
    if not phone:
        return {"status": "error", "msg": "Teléfono requerido"}
    return await gestor_solicitar_codigo(phone)


@app.post("/auth/verificar")
async def verificar(request: Request):
    data = await request.json()
    phone = (data.get("phone") or "").strip()
    code = (data.get("code") or "").strip()
    pwd = data.get("password") or ""
    email = (data.get("email") or "").strip().lower()

    result = await gestor_verificar(phone, code, pwd, email)
    if result.get("status") != "success":
        return result

    tg_id = result.get("telegram_id")
    nombre = result.get("nombre") or "Usuario"
    if tg_id is not None:
        state = load_state()
        for clave in list(state["usuarios_telegram"].keys()):
            if clave != str(tg_id) and (state["usuarios_telegram"][clave].get("email") or "").lower() == email:
                state["usuarios_telegram"].pop(clave, None)
        state["usuarios_telegram"][str(tg_id)] = {
            "telegram_id": tg_id,
            "telefono": phone,
            "nombre": nombre,
            "email": email,
            "activo": True,
            "fecha_registro": datetime.now(timezone.utc).isoformat(),
        }
        save_state(state)

    return {"status": "success", "user": nombre, "telegram_id": tg_id}


# ==============================================================================
# WORKFLOW: TEXTO / ENLACES
# ==============================================================================

@app.post("/webhook/telegram", dependencies=[Depends(require_internal_token)])
async def webhook_telegram(payload: TelegramWebhookPayload):
    estado = load_state()
    cliente_id = resolver_cliente_id(estado, payload.auth_user_id, payload.cliente_id)
    links = extraer_links(payload.contenido_texto or "")
    if not links:
        links = extraer_links(" ".join(payload.links or []))
    has_links = payload.has_links if payload.has_links is not None else len(links) > 0

    nlp_result = await call_detector(payload.contenido_texto, cliente_id, payload.message_id)
    url_result = await analyze_urls(links) if has_links else {"max_score": 0.0, "indicators": [], "details": []}

    nlp_risk = float(nlp_result.get("riesgo", 0.0))
    url_risk = float(url_result.get("max_score", 0.0))
    if patron_captcha_falso(payload.contenido_texto or "", links):
        url_risk = max(url_risk, 0.85)
        url_result["max_score"] = url_risk
        url_result.setdefault("indicators", []).append("patron_captcha_falso")
    if patron_premio_falso(payload.contenido_texto or "", links):
        url_risk = max(url_risk, 0.85)
        url_result["max_score"] = url_risk
        url_result.setdefault("indicators", []).append("patron_premio_falso")
    if patron_bloqueo_cuenta(payload.contenido_texto or "", links):
        url_risk = max(url_risk, 0.85)
        url_result["max_score"] = url_risk
        url_result.setdefault("indicators", []).append("patron_bloqueo_cuenta")
    verdict = combine_verdict(nlp_risk, url_risk, 0.0)

    mitigation = {"executed": False, "detail": "Sin acción requerida"}
    if (
        verdict["veredicto_final"] == "PELIGROSO"
        and payload.auto_delete
        and payload.auth_user_id is not None
        and payload.chat_id is not None
        and payload.message_id
    ):
        reason = f"TeleShield detectó phishing/enlace malicioso (riesgo {int(verdict['riesgo_final'] * 100)}%)"
        del_res = await call_gestor_delete(payload.auth_user_id, payload.chat_id, payload.message_id, reason)
        mitigation = {"executed": del_res.get("status") == "ok", "detail": del_res}
        await send_telegram_bot_alert(
            f"TeleShield Alerta ({payload.username}): {reason}\nTexto: {payload.contenido_texto[:180]}"
        )

    _guardar_evento({
        "tipo": "Phishing" if verdict["veredicto_final"] == "PELIGROSO" else "Mensaje",
        "mensaje_id": payload.message_id,
        "cliente_id": cliente_id,
        "auth_user_id": payload.auth_user_id,
        "chat_id": payload.chat_id,
        "username": payload.username,
        "texto": payload.contenido_texto[:300],
        "has_links": has_links,
        "has_file": False,
        "links": links,
        "veredicto": verdict["veredicto_final"],
        "riesgo": verdict["riesgo_final"],
        "indicadores": list(dict.fromkeys(
            (nlp_result.get("indicadores") or []) + (url_result.get("indicators") or [])
        )),
        "mitigado": bool(mitigation.get("executed")),
        "detalle": f"NLP={nlp_risk} | URL={url_risk} | Indicadores: "
        + ", ".join(nlp_result.get("indicadores", []) + url_result.get("indicators", [])),
        "fecha": datetime.now(timezone.utc).isoformat(),
    })

    return {
        "status": "ok",
        "veredicto_final": verdict["veredicto_final"],
        "riesgo_final": verdict["riesgo_final"],
        "nlp": nlp_result,
        "urls": url_result,
        "mitigacion": mitigation,
    }


@app.post("/webhook/attachment", dependencies=[Depends(require_internal_token)])
async def webhook_attachment(payload: AttachmentEventPayload):
    detalles = payload.detalles or {}
    indicadores = detalles.get("indicadores") or []
    cliente_id = resolver_cliente_id(load_state(), payload.auth_user_id, payload.cliente_id)
    _guardar_evento({
        "tipo": "Malware",
        "mensaje_id": payload.message_id,
        "cliente_id": cliente_id,
        "auth_user_id": payload.auth_user_id,
        "chat_id": payload.chat_id,
        "texto": f"Archivo adjunto: {payload.filename}",
        "has_links": False,
        "has_file": True,
        "archivo": payload.filename,
        "links": [],
        "indicadores": indicadores,
        "mitigado": False,
        "veredicto": payload.veredicto,
        "riesgo": payload.archivo_score,
        "detalle": f"Archivo: {payload.filename} ({payload.veredicto})",
        "fecha": datetime.now(timezone.utc).isoformat(),
    })
    return {"status": "ok"}


@app.post("/webhook/attachment/scan", dependencies=[Depends(require_internal_token)])
async def webhook_attachment_scan(
    filename: str = Form(...),
    size_mb: float = Form(0.0),
    auth_user_id: Optional[int] = Form(None),
    chat_id: Optional[int] = Form(None),
    message_id: int = Form(0),
    cliente_id: Optional[str] = Form(None),
    username: Optional[str] = Form("desconocido"),
    data: Optional[UploadFile] = File(None),
):
    """Recibe un adjunto desde el worker de Telegram, decide y ordena mitigación."""
    cliente_id = resolver_cliente_id(load_state(), auth_user_id, cliente_id)
    lower_name = (filename or "").lower()
    ext = os.path.splitext(lower_name)[1]

    veredicto = "LIMPIO"
    score = 0.0
    virus = "Ninguno"
    indicadores: List[str] = []

    max_bytes = LIMITE_PESO_MB * 1024 * 1024
    declarado = getattr(data, "size", None)
    excede = size_mb > LIMITE_PESO_MB or (declarado is not None and declarado > max_bytes)

    if ext in EXTENSIONES_PROHIBIDAS:
        veredicto, score, virus = "PELIGROSO", 1.0, f"ProhibitedExtension.{ext.lstrip('.')}"
        indicadores = ["extension_prohibida"]
    elif excede:
        veredicto, score, virus = "LIMITE_EXCEDIDO", 0.0, "OversizeFile"
        indicadores = ["excede_limite_peso"]
    elif data is not None:
        raw = await data.read()
        if len(raw) > max_bytes:
            veredicto, score, virus = "LIMITE_EXCEDIDO", 0.0, "OversizeFile"
            indicadores = ["excede_limite_peso"]
        else:
            res = await call_analizador(raw, filename, message_id)
            analysis = res.get("analysis", {})
            veredicto = analysis.get("veredicto", "LIMPIO")
            score = float(analysis.get("archivo_score", 0.0))
            virus = analysis.get("virus", "Ninguno")
            indicadores = analysis.get("indicadores", [])

    should_delete = veredicto in ("PELIGROSO", "SOSPECHOSO")
    mitigation = {"executed": False, "detail": "Sin acción requerida"}
    if should_delete and auth_user_id is not None and chat_id is not None and message_id:
        reason = f"TeleShield: archivo '{filename}' clasificado {veredicto}"
        del_res = await call_gestor_delete(auth_user_id, chat_id, message_id, reason)
        mitigation = {"executed": del_res.get("status") == "ok", "detail": del_res}

    _guardar_evento({
        "tipo": "Malware" if veredicto in ("PELIGROSO", "SOSPECHOSO") else "Archivo",
        "mensaje_id": message_id,
        "cliente_id": cliente_id,
        "auth_user_id": auth_user_id,
        "chat_id": chat_id,
        "username": username,
        "texto": f"Archivo adjunto: {filename}",
        "has_links": False,
        "has_file": True,
        "archivo": filename,
        "links": [],
        "veredicto": veredicto,
        "riesgo": score,
        "virus": virus,
        "indicadores": indicadores,
        "mitigado": bool(mitigation.get("executed")),
        "detalle": f"Archivo: {filename} ({veredicto}) | {virus}",
        "fecha": datetime.now(timezone.utc).isoformat(),
    })

    return {
        "status": "ok",
        "veredicto": veredicto,
        "archivo_score": score,
        "virus": virus,
        "indicadores": indicadores,
        "deleted": should_delete,
        "mitigacion": mitigation,
    }


@app.post("/orchestrate", dependencies=[Depends(require_internal_token)])
async def orchestrate_full(
    mensaje: str = Form(""),
    cliente_id: Optional[str] = Form(None),
    mensaje_id: int = Form(0),
    archivo: Optional[UploadFile] = File(None),
):
    links = extraer_links(mensaje or "")
    nlp_result = await call_detector(mensaje, cliente_id, mensaje_id)
    url_result = await analyze_urls(links) if links else {"max_score": 0.0, "indicators": [], "details": []}

    file_result: Optional[Dict[str, Any]] = None
    file_risk = 0.0
    if archivo is not None:
        max_bytes = LIMITE_PESO_MB * 1024 * 1024
        declarado = getattr(archivo, "size", None)
        if declarado is not None and declarado > max_bytes:
            raise HTTPException(status_code=413, detail="El archivo excede el límite permitido")
        raw = await archivo.read()
        if len(raw) > max_bytes:
            raise HTTPException(status_code=413, detail="El archivo excede el límite permitido")
        file_result = await call_analizador(raw, archivo.filename or "adjunto.bin", mensaje_id)
        file_risk = float(file_result.get("analysis", {}).get("archivo_score", 0.0))

    verdict = combine_verdict(
        float(nlp_result.get("riesgo", 0.0)),
        float(url_result.get("max_score", 0.0)),
        file_risk,
    )

    _guardar_evento({
        "tipo": "Malware" if file_risk >= RISK_DELETE_THRESHOLD else (
            "Phishing" if verdict["veredicto_final"] == "PELIGROSO" else "Mensaje"),
        "mensaje_id": mensaje_id,
        "cliente_id": cliente_id,
        "texto": mensaje[:300] if mensaje else f"Archivo: {archivo.filename if archivo else ''}",
        "has_links": len(links) > 0,
        "has_file": archivo is not None,
        "archivo": (archivo.filename if archivo else None),
        "links": links,
        "veredicto": verdict["veredicto_final"],
        "riesgo": verdict["riesgo_final"],
        "indicadores": list(dict.fromkeys(
            (nlp_result.get("indicadores") or []) + (url_result.get("indicators") or [])
        )),
        "mitigado": False,
        "detalle": f"NLP={nlp_result.get('riesgo', 0)} | URL={url_result.get('max_score', 0)} | Archivo={file_risk}",
        "fecha": datetime.now(timezone.utc).isoformat(),
    })

    return {
        "status": "ok",
        "veredicto_final": verdict["veredicto_final"],
        "riesgo_final": verdict["riesgo_final"],
        "nlp": nlp_result,
        "urls": url_result,
        "archivo": file_result,
    }


# ==============================================================================
# MÉTRICAS Y ADMINISTRACIÓN
# ==============================================================================

@app.get("/api/metricas")
async def api_metricas(request: Request):
    session = obtener_sesion(request)
    if not session:
        raise HTTPException(status_code=401, detail="Sesión no iniciada")

    state = load_state()
    user_events = _eventos_usuario(state, session["email"])
    links_count = sum(1 for e in user_events if e.get("has_links"))
    files_count = sum(1 for e in user_events if e.get("tipo") == "Malware" or e.get("has_file"))
    return {
        "status": "ok",
        "links_procesados": links_count,
        "archivos_procesados": files_count,
        "mensajes_analizados": len(user_events),
        "peligrosos": sum(1 for e in user_events if e.get("veredicto") == "PELIGROSO"),
        "sospechosos": sum(1 for e in user_events if e.get("veredicto") == "SOSPECHOSO"),
        "mitigaciones": sum(1 for e in user_events if e.get("mitigado")),
    }


@app.get("/api/eventos")
async def api_eventos(request: Request, limit: int = 50):
    session = obtener_sesion(request)
    if not session:
        raise HTTPException(status_code=401, detail="Sesión no iniciada")
    state = load_state()
    user_events = _eventos_usuario(state, session["email"])
    max_items = max(1, min(limit, 200))
    return {"status": "ok", "total": len(user_events), "eventos": user_events[:max_items]}


@app.post("/api/feedback")
async def api_feedback(request: Request):
    session = obtener_sesion(request)
    if not session:
        raise HTTPException(status_code=401, detail="Sesión no iniciada")

    data = await request.json()
    texto = (data.get("texto") or "").strip()
    etiqueta = 1 if data.get("etiqueta_real") == 1 else 0
    if not texto:
        raise HTTPException(status_code=400, detail="Texto requerido")

    categoria = (data.get("categoria") or "").strip() or "reporte_usuario"
    mensaje_id = data.get("mensaje_id")

    resultado = await call_detector_feedback(
        texto,
        etiqueta,
        categoria,
        session.get("email") or "usuario",
        mensaje_id,
    )
    return resultado


@app.get("/api/reportes")
async def api_reportes(request: Request):
    session = obtener_sesion(request)
    if not session:
        raise HTTPException(status_code=401, detail="Sesión no iniciada")

    state = load_state()
    eventos = _eventos_usuario(state, session["email"])

    distribucion = {"LIMPIO": 0, "SOSPECHOSO": 0, "PELIGROSO": 0, "LIMITE_EXCEDIDO": 0}
    actividad: Dict[str, Dict[str, Any]] = {}
    indicadores: Dict[str, int] = {}
    top_links: Dict[str, int] = {}
    top_archivos: Dict[str, int] = {}
    mitigaciones = 0

    for e in eventos:
        veredicto = e.get("veredicto") or "LIMPIO"
        distribucion[veredicto] = distribucion.get(veredicto, 0) + 1

        fecha = (e.get("fecha") or "")[:10]
        if fecha:
            dia = actividad.setdefault(fecha, {"fecha": fecha, "total": 0, "peligrosos": 0})
            dia["total"] += 1
            if veredicto == "PELIGROSO":
                dia["peligrosos"] += 1

        for ind in (e.get("indicadores") or []):
            indicadores[ind] = indicadores.get(ind, 0) + 1

        if e.get("mitigado"):
            mitigaciones += 1

        for link in (e.get("links") or []):
            host = urlparse(link).hostname or link
            top_links[host] = top_links.get(host, 0) + 1

        archivo = e.get("archivo")
        if archivo:
            top_archivos[archivo] = top_archivos.get(archivo, 0) + 1

    def _top(dic: Dict[str, int], n: int = 8) -> List[Dict[str, Any]]:
        return [{"nombre": k, "total": v} for k, v in sorted(dic.items(), key=lambda kv: (-kv[1], kv[0]))[:n]]

    return {
        "status": "ok",
        "total_eventos": len(eventos),
        "distribucion_veredicto": distribucion,
        "actividad_por_dia": sorted(actividad.values(), key=lambda x: x["fecha"])[-14:],
        "detecciones_por_indicador": _top(indicadores),
        "mitigaciones_aplicadas": {"total": mitigaciones, "eventos": len(eventos)},
        "top_enlaces": _top(top_links),
        "top_archivos": _top(top_archivos),
    }


@app.get("/api/stream")
async def api_stream(request: Request):
    session = obtener_sesion(request)
    if not session:
        raise HTTPException(status_code=401, detail="Sesión no iniciada")

    email = session["email"].lower()
    queue: asyncio.Queue = asyncio.Queue()
    entry = (email, queue)
    _sse_subscribers.add(entry)

    async def event_generator():
        try:
            yield ": conectado\n\n"
            while True:
                try:
                    evento = await asyncio.wait_for(queue.get(), timeout=20)
                    yield f"data: {json.dumps(evento, ensure_ascii=False)}\n\n"
                except asyncio.TimeoutError:
                    yield ": keep-alive\n\n"
        except asyncio.CancelledError:
            pass
        finally:
            _sse_subscribers.discard(entry)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
            "Connection": "keep-alive",
        },
    )


@app.get("/api/telegram/estado")
async def telegram_estado(request: Request):
    session = obtener_sesion(request)
    if not session:
        raise HTTPException(status_code=401, detail="Sesión requerida")

    email = (session.get("email") or "").lower()
    state = load_state()
    registro = None
    for clave, usuario in state.get("usuarios_telegram", {}).items():
        if (usuario.get("email") or "").lower() == email:
            registro = (clave, usuario)
            break

    activos = {}
    for usuario in await gestor_usuarios():
        if usuario.get("telegram_id") is not None:
            activos[int(usuario["telegram_id"])] = bool(usuario.get("activo", False))

    if not registro:
        return {"status": "ok", "vinculado": False, "email": email, "usuario": None}

    clave, usuario = registro
    tg_id = int(clave)
    return {
        "status": "ok",
        "vinculado": True,
        "email": email,
        "usuario": {
            "telegram_id": tg_id,
            "nombre": usuario.get("nombre", ""),
            "telefono": usuario.get("telefono", ""),
            "email": usuario.get("email", ""),
            "activo": activos.get(tg_id, False),
            "fecha_registro": usuario.get("fecha_registro", ""),
        },
    }


@app.post("/api/telegram/desvincular")
async def telegram_desvincular(request: Request):
    session = obtener_sesion(request)
    if not session:
        raise HTTPException(status_code=401, detail="Sesión requerida")

    email = (session.get("email") or "").lower()
    state = load_state()
    clave_encontrada = None
    for clave, usuario in state.get("usuarios_telegram", {}).items():
        if (usuario.get("email") or "").lower() == email:
            clave_encontrada = clave
            break

    if not clave_encontrada:
        return {"status": "ok", "msg": "No hay escudo vinculado"}

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            await client.post(
                f"{GESTOR_URL}/internal/telegram/desactivar",
                json={"telegram_id": int(clave_encontrada)},
            )
    except Exception as exc:
        print(f"[WARN] No se pudo desactivar la sesión de Telegram: {exc}")

    state["usuarios_telegram"].pop(clave_encontrada, None)
    save_state(state)
    return {"status": "ok", "msg": "Escudo desvinculado"}


@app.get("/api/admin/metricas_globales")
async def admin_metricas_globales(request: Request):
    session = obtener_sesion(request)
    if not session or session.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Acceso denegado")
    state = load_state()
    eventos = state.get("eventos", [])
    return {
        "status": "ok",
        "total_usuarios": len(state.get("usuarios_telegram", {})),
        "total_links": sum(1 for e in eventos if e.get("has_links")),
        "total_malware": sum(1 for e in eventos if e.get("veredicto") == "PELIGROSO"),
        "total_archivos": sum(1 for e in eventos if e.get("has_file")),
    }


@app.get("/api/admin/usuarios")
async def admin_usuarios(request: Request):
    session = obtener_sesion(request)
    if not session or session.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Acceso denegado")

    state = load_state()
    activos = {int(u["telegram_id"]): u.get("activo", False) for u in await gestor_usuarios() if u.get("telegram_id") is not None}
    usuarios = []
    for u in state.get("usuarios_telegram", {}).values():
        tg_id = int(u["telegram_id"])
        is_online = activos.get(tg_id, False)
        usuarios.append({
            "telegram_id": tg_id,
            "telefono": u.get("telefono", ""),
            "nombre": u.get("nombre", ""),
            "email": u.get("email") or "No asociado",
            "fecha_registro": u.get("fecha_registro", ""),
            "status": "Activo" if is_online else "Vinculado",
        })
    return {"status": "ok", "usuarios": usuarios}


@app.get("/api/admin/alertas")
async def admin_alertas(request: Request):
    session = obtener_sesion(request)
    if not session or session.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Acceso denegado")
    state = load_state()
    alertas = [
        {
            "tipo": e.get("tipo", "Phishing"),
            "mensaje_id": e.get("mensaje_id", 0),
            "detalle": e.get("detalle", ""),
            "fecha": e.get("fecha", ""),
            "texto": e.get("texto", ""),
        }
        for e in state.get("eventos", [])
        if e.get("veredicto") in ("PELIGROSO", "SOSPECHOSO")
    ]
    return {"status": "ok", "alertas": alertas[:50]}


@app.post("/api/admin/crear_administrador")
async def admin_crear_administrador(request: Request):
    session = obtener_sesion(request)
    if not session or session.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Acceso denegado")

    data = await request.json()
    new_email = (data.get("email") or "").strip().lower()
    new_password = data.get("password") or ""
    if not new_email or not new_password:
        raise HTTPException(status_code=400, detail="Email y contraseña requeridos")

    p_hash = hash_password(new_password)
    state = load_state()
    state["administradores"][new_email] = {
        "email": new_email,
        "password_hash": p_hash,
        "creado": datetime.now(timezone.utc).isoformat(),
    }
    save_state(state)
    return {"status": "ok", "msg": f"Administrador {new_email} añadido correctamente"}


@app.get("/api/health/services")
async def api_health_services():
    targets = {
        "gestor": f"{GESTOR_URL}/health",
        "adjuntos": f"{ANALIZADOR_URL}/health",
        "detector": f"{DETECTOR_URL}/health",
    }
    statuses = {}
    async with httpx.AsyncClient(timeout=3.0) as client:
        for key, url in targets.items():
            try:
                resp = await client.get(url)
                statuses[key] = resp.status_code == 200
            except Exception:
                statuses[key] = False
    statuses["control-plane"] = True
    return {"status": "ok", "services": statuses}


# ==============================================================================
# COMPROBACIÓN DE ACTUALIZACIONES (GitHub)
# ==============================================================================

_VERSION_CACHE: Dict[str, Any] = {"ts": 0.0, "data": None}
_VERSION_TTL = 600


def _parse_version(v: str) -> tuple:
    v = (v or "").strip().lstrip("vV")
    parts = []
    for p in v.split("."):
        try:
            parts.append(int(re.split(r"[^0-9]", p)[0]))
        except (ValueError, IndexError):
            parts.append(0)
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts[:3])


async def _check_update() -> Dict[str, Any]:
    now = time.time()
    if _VERSION_CACHE["data"] is not None and (now - _VERSION_CACHE["ts"]) < _VERSION_TTL:
        return _VERSION_CACHE["data"]

    data: Dict[str, Any] = {
        "current": VERSION,
        "latest": None,
        "update_available": False,
        "repo": GITHUB_REPO,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "error": None,
    }
    try:
        async with httpx.AsyncClient(timeout=6.0) as client:
            headers = {"Accept": "application/vnd.github+json"}
            resp = await client.get(f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest", headers=headers)
            if resp.status_code == 200:
                data["latest"] = (resp.json() or {}).get("tag_name")
            elif resp.status_code == 404:
                resp = await client.get(f"https://api.github.com/repos/{GITHUB_REPO}/tags", headers=headers)
                if resp.status_code == 200:
                    tags = resp.json() or []
                    if tags:
                        data["latest"] = tags[0].get("name")
                else:
                    data["error"] = f"GitHub HTTP {resp.status_code}"
            else:
                data["error"] = f"GitHub HTTP {resp.status_code}"
    except Exception as exc:
        data["error"] = str(exc)

    if data["latest"]:
        data["update_available"] = _parse_version(data["latest"]) > _parse_version(VERSION)

    _VERSION_CACHE["ts"] = now
    _VERSION_CACHE["data"] = data
    return data


@app.get("/api/version")
async def api_version():
    return {"status": "ok", **await _check_update()}


# ==============================================================================
# PORTAL WEB ESTÁTICO
# ==============================================================================

@app.get("/")
async def serve_root():
    index_file = STATIC_DIR / "index.html"
    if index_file.exists():
        return FileResponse(index_file)
    return JSONResponse({"status": "ok", "service": "05-control-plane"})


if STATIC_DIR.exists():
    app.mount("/", StaticFiles(directory=str(STATIC_DIR), html=True), name="static")


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=int(os.getenv("CONTROL_PLANE_PORT", "8004")))
