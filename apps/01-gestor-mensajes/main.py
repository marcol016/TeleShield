import asyncio
import json
import os
import random
import re
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import aiohttp
import socks
import uvicorn
from dotenv import load_dotenv
from fastapi import FastAPI, Request
from telethon import TelegramClient, events
from telethon.errors import SessionPasswordNeededError
from telethon.sessions import StringSession

load_dotenv()

APP_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.getenv("DATA_DIR", str(APP_DIR / "data")))
TEMP_DIR = DATA_DIR / "temp_files"
STATE_FILE = DATA_DIR / "teleshield_worker_state.json"
PROXIES_CACHE_FILE = DATA_DIR / "proxies_cache.txt"

DATA_DIR.mkdir(parents=True, exist_ok=True)
TEMP_DIR.mkdir(parents=True, exist_ok=True)

API_ID_RAW = os.getenv("API_ID", "").strip()
API_ID = int(API_ID_RAW) if API_ID_RAW.isdigit() else 0
API_HASH = os.getenv("API_HASH", "").strip()

USE_PROXIES = os.getenv("USE_PROXIES", "false").lower() in ("1", "true", "yes")
WEBSHARE_API_URL = os.getenv("WEBSHARE_API_URL", "").strip()

# El plano de control (05) es quien orquesta el flujo y toma las decisiones.
CONTROL_PLANE_URL = os.getenv("CONTROL_PLANE_URL", "http://127.0.0.1:8004").rstrip("/")
INTERNAL_API_TOKEN = (os.getenv("INTERNAL_API_TOKEN") or os.getenv("SECRET_TOKEN_N8N") or "").strip()
INTERNAL_HEADERS = {"X-Internal-Token": INTERNAL_API_TOKEN} if INTERNAL_API_TOKEN else {}

LIMITE_PESO_MB = int(os.getenv("LIMITE_PESO_MB", "20"))
EXTENSIONES_PROHIBIDAS = {
    ".exe", ".msi", ".bat", ".sh", ".py", ".js", ".vbs",
    ".scr", ".cmd", ".jar", ".ps1", ".elf", ".bin", ".com",
}

POOL_PROXIES: List[Dict[str, Any]] = []
clientes_activos: Dict[int, TelegramClient] = {}
logueos_pendientes: Dict[str, Dict[str, Any]] = {}
conexiones_en_curso: set = set()
state_lock = asyncio.Lock()


# ==============================================================================
# PERSISTENCIA DE SESIONES TELEGRAM (SOLO WORKER)
# ==============================================================================

def _default_state() -> Dict[str, Any]:
    return {"usuarios_telegram": {}}


def load_state() -> Dict[str, Any]:
    if not STATE_FILE.exists():
        state = _default_state()
        save_state(state)
        return state
    try:
        with open(STATE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        data.setdefault("usuarios_telegram", {})
        return data
    except Exception:
        state = _default_state()
        save_state(state)
        return state


def save_state(state: Dict[str, Any]) -> None:
    tmp_path = STATE_FILE.with_suffix(".tmp")
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2, ensure_ascii=False)
    os.replace(tmp_path, STATE_FILE)


# ==============================================================================
# PROXIES OPCIONALES Y CONEXIÓN TELETHON
# ==============================================================================

async def cargar_proxies():
    global POOL_PROXIES
    POOL_PROXIES = []
    if not USE_PROXIES or not WEBSHARE_API_URL:
        return

    texto_proxies = ""
    try:
        async with aiohttp.ClientSession() as session:
            async with session.get(WEBSHARE_API_URL, timeout=8) as resp:
                if resp.status == 200:
                    texto_proxies = await resp.text()
                    PROXIES_CACHE_FILE.write_text(texto_proxies, encoding="utf-8")
    except Exception as exc:
        print(f"[WARN] Error obteniendo proxies Webshare ({exc}). Conexión directa.")

    if not texto_proxies and PROXIES_CACHE_FILE.exists():
        texto_proxies = PROXIES_CACHE_FILE.read_text(encoding="utf-8")

    for linea in texto_proxies.splitlines():
        partes = linea.strip().split(":")
        if len(partes) == 4 and partes[1].isdigit():
            POOL_PROXIES.append({
                "ip": partes[0], "puerto": int(partes[1]),
                "user": partes[2], "pass": partes[3],
            })


def obtener_proxy_aleatorio():
    if not POOL_PROXIES:
        return None
    p = random.choice(POOL_PROXIES)
    return (socks.SOCKS5, p["ip"], p["puerto"], True, p["user"], p["pass"])


async def conectar_usuario_telegram(reg: Dict[str, Any]):
    tg_id = int(reg["telegram_id"])
    if not API_ID or not API_HASH or tg_id in conexiones_en_curso:
        return
    actual = clientes_activos.get(tg_id)
    if actual is not None:
        if actual.is_connected():
            return
        clientes_activos.pop(tg_id, None)
    conexiones_en_curso.add(tg_id)
    try:
        client = TelegramClient(
            StringSession(reg["session_string"]),
            API_ID,
            API_HASH,
            proxy=obtener_proxy_aleatorio(),
        )
        await client.connect()
        if await client.is_user_authorized():
            client.add_event_handler(filtro_central, events.NewMessage)
            clientes_activos[tg_id] = client
            print(f"[OK] Worker: escucha activa para {reg.get('nombre')} (ID: {tg_id})")
        else:
            print(f"[WARN] Worker: sesión expirada para ID: {tg_id}")
    except Exception as exc:
        print(f"[WARN] Worker: error conectando sesión {tg_id}: {exc}")
    finally:
        conexiones_en_curso.discard(tg_id)


async def mantener_conexiones():
    while True:
        await asyncio.sleep(30)
        try:
            state = load_state()
            for reg in state.get("usuarios_telegram", {}).values():
                if not reg.get("activo", True) or not reg.get("session_string"):
                    continue
                tg_id = int(reg["telegram_id"])
                client = clientes_activos.get(tg_id)
                if client is not None and client.is_connected():
                    continue
                if tg_id not in conexiones_en_curso:
                    asyncio.create_task(conectar_usuario_telegram(reg))
        except Exception as exc:
            print(f"[WARN] Worker: monitor de conexiones: {exc}")


# ==============================================================================
# INTERCEPTOR DE MENSAJES -> PLANO DE CONTROL
# ==============================================================================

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


async def filtro_central(event):
    msg = event.message
    try:
        me = await event.client.get_me()
        auth_user_id = me.id
        chat_id = event.chat_id
        sender = await event.get_sender()
        username = getattr(sender, "username", None) or f"User_{getattr(sender, 'id', 'unknown')}"

        async with state_lock:
            state = load_state()
            user_rec = state["usuarios_telegram"].get(str(auth_user_id), {})
            cliente_email = user_rec.get("email")

        # --- ADJUNTOS: se delega toda decisión al plano de control ---
        if msg.file:
            filename = (getattr(msg.file, "name", None) or f"file_{msg.id}").lower()
            size_mb = (msg.file.size or 0) / (1024 * 1024)
            ext = os.path.splitext(filename)[1]

            enviar_bytes = ext not in EXTENSIONES_PROHIBIDAS and size_mb <= LIMITE_PESO_MB
            path = None
            try:
                if enviar_bytes:
                    path = await msg.download_media(file=str(TEMP_DIR))
                    async with aiohttp.ClientSession() as session:
                        form = aiohttp.FormData()
                        form.add_field("filename", filename)
                        form.add_field("size_mb", str(size_mb))
                        form.add_field("auth_user_id", str(auth_user_id))
                        form.add_field("chat_id", str(chat_id))
                        form.add_field("message_id", str(msg.id))
                        form.add_field("username", username)
                        if cliente_email:
                            form.add_field("cliente_id", cliente_email)
                        if path and os.path.exists(path):
                            with open(path, "rb") as fh:
                                form.add_field("data", fh.read(), filename=filename, content_type="application/octet-stream")
                        await session.post(f"{CONTROL_PLANE_URL}/webhook/attachment/scan", data=form, headers=INTERNAL_HEADERS, timeout=45)
                else:
                    async with aiohttp.ClientSession() as session:
                        form = aiohttp.FormData()
                        form.add_field("filename", filename)
                        form.add_field("size_mb", str(size_mb))
                        form.add_field("auth_user_id", str(auth_user_id))
                        form.add_field("chat_id", str(chat_id))
                        form.add_field("message_id", str(msg.id))
                        form.add_field("username", username)
                        if cliente_email:
                            form.add_field("cliente_id", cliente_email)
                        await session.post(f"{CONTROL_PLANE_URL}/webhook/attachment/scan", data=form, headers=INTERNAL_HEADERS, timeout=20)
            finally:
                if path and os.path.exists(path):
                    os.remove(path)
            return

        # --- TEXTO / ENLACES: al webhook del plano de control ---
        if msg.text:
            links = extraer_links(msg.text)
            payload = {
                "auth_user_id": auth_user_id,
                "chat_id": chat_id,
                "message_id": msg.id,
                "username": username,
                "cliente_id": cliente_email,
                "contenido_texto": msg.text,
                "has_links": len(links) > 0,
                "links": links,
                "auto_delete": True,
            }
            async with aiohttp.ClientSession() as session:
                try:
                    await session.post(f"{CONTROL_PLANE_URL}/webhook/telegram", json=payload, headers=INTERNAL_HEADERS, timeout=20)
                except Exception as exc:
                    print(f"[WARN] Worker: error enviando mensaje al plano de control: {exc}")

    except Exception as exc:
        print(f"[WARN] Worker: error en filtro_central: {exc}")


# ==============================================================================
# LIFESPAN
# ==============================================================================

@asynccontextmanager
async def lifespan(app: FastAPI):
    print("[OK] 01-gestor-mensajes (worker Telegram) iniciando")
    load_state()
    await cargar_proxies()
    state = load_state()
    for reg in state.get("usuarios_telegram", {}).values():
        if reg.get("activo", True) and reg.get("session_string"):
            asyncio.create_task(conectar_usuario_telegram(reg))
    asyncio.create_task(mantener_conexiones())
    yield
    print("[OK] 01-gestor-mensajes (worker Telegram) detenido")
    for client in list(clientes_activos.values()):
        try:
            await client.disconnect()
        except Exception:
            pass


app = FastAPI(title="TeleShield - Worker Telegram", version="3.0.0", lifespan=lifespan)


# ==============================================================================
# SALUD
# ==============================================================================

@app.get("/health")
async def health():
    return {
        "status": "ok",
        "service": "01-gestor-mensajes",
        "role": "telegram-worker",
        "telegram_configured": bool(API_ID and API_HASH),
        "active_clients": sum(1 for c in clientes_activos.values() if c.is_connected()),
        "control_plane": CONTROL_PLANE_URL,
    }


# ==============================================================================
# API INTERNA DE VINCULACIÓN TELEGRAM (la consume el 05-control-plane)
# ==============================================================================

@app.post("/internal/telegram/solicitar_codigo")
async def internal_solicitar_codigo(request: Request):
    if not API_ID or not API_HASH:
        return {"status": "error", "msg": "Faltan API_ID y API_HASH de Telegram en el .env"}

    data = await request.json()
    phone = (data.get("phone") or "").strip()
    if not phone:
        return {"status": "error", "msg": "Teléfono requerido"}

    client = TelegramClient(StringSession(), API_ID, API_HASH, proxy=obtener_proxy_aleatorio())
    await client.connect()
    try:
        sent_code = await client.send_code_request(phone)
        logueos_pendientes[phone] = {"client": client, "hash": sent_code.phone_code_hash}
        return {"status": "ok"}
    except Exception as exc:
        await client.disconnect()
        return {"status": "error", "msg": str(exc)}


@app.post("/internal/telegram/verificar")
async def internal_verificar(request: Request):
    data = await request.json()
    phone = (data.get("phone") or "").strip()
    code = (data.get("code") or "").strip()
    pwd = data.get("password") or ""
    email = (data.get("email") or "").strip().lower()

    temp = logueos_pendientes.get(phone)
    if not temp:
        return {"status": "error", "msg": "No hay un código pendiente para ese teléfono. Solicita uno nuevo."}

    client = temp["client"]
    try:
        try:
            await client.sign_in(phone, code)
        except SessionPasswordNeededError:
            if not pwd:
                return {"status": "requires_password", "msg": "Se requiere contraseña 2FA de Telegram."}
            await client.sign_in(password=pwd)

        me = await client.get_me()
        session_string = client.session.save()

        async with state_lock:
            state = load_state()
            previo = state["usuarios_telegram"].get(str(me.id), {})
            state["usuarios_telegram"][str(me.id)] = {
                "telegram_id": me.id,
                "telefono": phone,
                "nombre": me.first_name or me.username or "Usuario",
                "email": email or previo.get("email", ""),
                "session_string": session_string,
                "activo": True,
                "fecha_registro": datetime.now(timezone.utc).isoformat(),
            }
            save_state(state)

        client.add_event_handler(filtro_central, events.NewMessage)
        clientes_activos[me.id] = client
        logueos_pendientes.pop(phone, None)
        return {"status": "success", "telegram_id": me.id, "nombre": me.first_name or me.username or "Usuario", "telefono": phone}
    except Exception as exc:
        return {"status": "error", "msg": str(exc)}


@app.get("/internal/telegram/usuarios")
async def internal_usuarios():
    state = load_state()
    usuarios = []
    for u in state.get("usuarios_telegram", {}).values():
        tg_id = int(u["telegram_id"])
        usuarios.append({
            "telegram_id": tg_id,
            "telefono": u.get("telefono", ""),
            "nombre": u.get("nombre", ""),
            "email": u.get("email", ""),
            "activo": tg_id in clientes_activos and clientes_activos[tg_id].is_connected(),
        })
    return {"status": "ok", "usuarios": usuarios}


@app.post("/internal/telegram/activar")
async def internal_activar(request: Request):
    data = await request.json()
    tg_id = data.get("telegram_id")
    session_string = data.get("session_string")
    if not tg_id or not session_string:
        return {"status": "error", "msg": "telegram_id y session_string requeridos"}
    reg = {"telegram_id": tg_id, "session_string": session_string, "nombre": data.get("nombre", "Usuario")}
    await conectar_usuario_telegram(reg)
    return {"status": "ok", "active_clients": len(clientes_activos)}


@app.post("/internal/telegram/desactivar")
async def internal_desactivar(request: Request):
    data = await request.json()
    try:
        tg_id = int(data.get("telegram_id"))
    except (TypeError, ValueError):
        return {"status": "error", "msg": "telegram_id requerido"}

    client = clientes_activos.pop(tg_id, None)
    if client is not None:
        try:
            await client.disconnect()
        except Exception:
            pass
    conexiones_en_curso.discard(tg_id)

    async with state_lock:
        state = load_state()
        state.get("usuarios_telegram", {}).pop(str(tg_id), None)
        save_state(state)
    return {"status": "ok"}


# ==============================================================================
# MITIGACIÓN (la invoca el plano de control)
# ==============================================================================

@app.post("/api/borrar_mensaje")
async def api_borrar_mensaje(request: Request):
    data = await request.json()
    try:
        auth_user_id = int(data.get("auth_user_id"))
        chat_id = int(data.get("chat_id"))
        message_id = int(data.get("message_id"))
    except (TypeError, ValueError):
        return {"status": "error", "msg": "Parámetros inválidos"}
    motivo = data.get("motivo") or "Contenido peligroso detectado por TeleShield"

    client = clientes_activos.get(auth_user_id)
    if not client:
        return {"status": "error", "msg": "El cliente de Telegram no está activo en esta instancia."}

    try:
        await client.delete_messages(chat_id, [message_id])
        await client.send_message("me", f"TeleShield: mensaje eliminado automáticamente.\nMotivo: {motivo}")
        return {"status": "ok", "msg": "Mensaje eliminado en Telegram"}
    except Exception as exc:
        return {"status": "error", "msg": str(exc)}


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=int(os.getenv("GESTOR_PORT", "8000")))
