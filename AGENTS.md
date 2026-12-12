# AGENTS.md — Contexto del proyecto (para asistentes IA)

> Documento de contexto persistente. Léelo antes de tocar el código para evitar
> re-explorar el repo. Mantener actualizado al cambiar arquitectura o contratos.

## 1. Qué es
**STACPP / TeleShield**: plataforma de detección y mitigación de phishing en Telegram.
Intercepta mensajes/adjuntos, calcula riesgo (NLP + heurísticas de URL + reputación +
ClamAV) y aplica mitigación (borrar/alerta) con **un único panel web** (uso personal/single-user).

Repo: raíz del proyecto (carpeta clonada en local).
Entorno dev: **Windows + PowerShell 5.1**, Docker 29.x. Producción objetivo: Docker en host único / VPS (sin dependencias cloud).

## 2. Arquitectura actual (importante)
`05-control-plane` **reemplazó** a `04-orquestador` y a los flujos **n8n**.

```
Internet → 05-control-plane:8004  (panel web + API, expuesto en localhost:8004)
              ├─ 01-gestor-mensajes:8000  (WORKER Telethon, sin web)
              ├─ 02-analizador-adjuntos:8001 (ClamAV)
              └─ 03-detector-phishing:8002  (DistilBERT)
```

- **05** es el único que sirve web/login/sesión/admin y orquesta el flujo (expone `8004` al host).
- **01** ya NO hace login ni sirve frontend. Solo Telethon + API interna y reenvía al 05.
- `nginx` es **opcional** y vive bajo el perfil `proxy` de `compose.yml`; solo hace falta con dominio propio.
- `compose.yml` incluye: `01, 02, 03, 05, clamav-service` (imágenes propias multi-stage en `apps/*/Dockerfile`).
- `04-orquestador` y n8n NO están en compose (solo legado/referencia).

## 3. Flujo de login (secuencia acordada con el usuario)
**Cuenta → Telegram → Dashboard (único panel)**
1. `/auth/register_owner` (crea la cuenta del propietario en el primer acceso) o
   `/auth/local_login` (inicia sesión si ya existe) → setea cookies.
2. Si no hay Telegram vinculado: `/auth/solicitar_codigo` → `/auth/verificar` (2FA opcional).
3. Todo (usuario y admin) cae en `dashboard.html` (**panel único**; `admin.html` fue eliminado
   y sus funciones —servicios, registro de amenazas, menú personal— se fusionaron en el dashboard).

Frontend relevante:
- `web/stacpp/static/js/login.js` — incluye un IIFE `reanudarVinculacion` que retoma el paso
  de Telegram si ya hay sesión de usuario sin `tg_user`.
- `web/stacpp/static/js/auth-check.js` — redirecciones por estado (index/login/dashboard).
- `web/stacpp/static/js/dashboard.js` — pipeline en vivo + feed SSE + reportes + feedback (por usuario).
- `web/stacpp/static/js/admin.js` — `serviceMap` contra `/api/health/services`, registro de amenazas,
  export CSV y el menú personal retro (Mi Cuenta/Imágenes/Aspecto/Sistema). Se carga junto a dashboard.js.

## 4. Contratos entre servicios (endpoints)
### 05-control-plane (`apps/05-control-plane/main.py`)
- Auth: `POST /auth/local_login`, `GET /auth/check_user`, `POST /auth/solicitar_codigo`,
  `POST /auth/verificar`, `GET /auth/me`, `POST /auth/admin_login`
- Usuario: `GET /api/metricas` (incluye `peligrosos`, `sospechosos`, `mitigaciones`)
- **Panel por usuario**: `GET /api/eventos` (filtra por `cliente_id == email` de la sesión),
  `GET /api/reportes` (veredictos, actividad/día, indicadores, mitigaciones, top enlaces/archivos),
  `GET /api/stream` (**SSE** en tiempo real; broker en memoria `_sse_subscribers` filtra por email).
- Admin: `GET /api/admin/metricas_globales`, `/api/admin/usuarios`, `/api/admin/alertas`,
  `POST /api/admin/crear_administrador` (403 sin sesión admin)
- **Menú personal**: `GET /api/telegram/estado` (vinculado + `usuario{telegram_id,nombre,telefono,email,activo}`),
  `POST /api/telegram/desvincular` (desactiva en 01 vía `/internal/telegram/desactivar` y borra el mapeo)
- Ingesta: `POST /webhook/telegram`, `POST /webhook/attachment/scan`, `POST /orchestrate`
- Salud: `GET /api/health/services` → `{ "01": bool, "02": bool, "03": bool, "05": bool }`
- **Actualizaciones**: `GET /api/version` → consulta el último release/tag de GitHub (`GITHUB_REPO`) y
  compara con `VERSION` (constante en `main.py`). Devuelve `current`, `latest`, `update_available`.
  Cachea 10 min (`_VERSION_CACHE`). Se muestra en la pestaña "Sistema" del menú personal (`admin.js`).
- Sirve estáticos de `/webs` (copiados dentro de la imagen 05 desde `web/stacpp/static`).

### 01-gestor-mensajes (`apps/01-gestor-mensajes/main.py`) — worker
- `GET /health`
- `POST /internal/telegram/solicitar_codigo`
- `POST /internal/telegram/verificar`
- `GET  /internal/telegram/usuarios`
- `POST /internal/telegram/activar`
- `POST /api/borrar_mensaje`  (mitigación)
- Reenvía al 05 vía `CONTROL_PLANE_URL=http://05-control-plane:8004`.
- Si Telethon no está configurado (`API_ID`/`API_HASH` ausentes) responde
  "El cliente de Telegram no está activo en esta instancia." (fallback esperado).

### 02 / 03
- Análisis internos; 03 expone NLP y devuelve `modelo_phishing_prob`.

## 5. Integración del modelo NLP (03)
- Modelo: `marco16/spear-phishing` (DistilBERTForSequenceClassification), descargado en
  `apps/03-detector-phishing/checkpoint-75/` (config.json, model.safetensors).
- Tokenizer de `distilbert-base-multilingual-cased` (vocab.txt, tokenizer.json,
  tokenizer_config.json) copiado a `checkpoint-75/`.
- `id2label`: 0→LABEL_0 (legítimo), 1→LABEL_1 (phishing); **prob[1] = phishing**.
- Carga lazy con fallback si falla: `apps/03-detector-phishing/model/classifier.py`.
- `core/engine.py` integra el resultado: `riesgo_total = max(riesgo_total, modelo_phishing_prob)`
  (el modelo solo puede **subir** el riesgo).
- `core/types.py` añade `modelo_phishing_prob` a `AnalysisResult` y `to_legacy_dict`.
- `config/default_config.yaml` tiene sección `classifier`.
- `requirements3.txt` instala transformers/huggingface_hub; `torch` se instala en el `Dockerfile`
  según `TARGETARCH`: en `arm64` desde PyPI (wheels `manylinux_2_28_aarch64`), en `amd64` desde el
  índice CPU `https://download.pytorch.org/whl/cpu`.
- Descarga opcional del checkpoint/tokenizer: `./scripts/download-model.sh` (crea `.venv` aislado).
  El stack funciona sin checkpoint (heurísticas + similitud semántica).

## 6. Reputación de URLs (05)
`apps/05-control-plane/url_analyzer.py`:
- Heurísticas: IP literal, muchos subdominios, sin HTTPS, keywords phishing, urgencia, etc.
- **VirusTotal v3 activo**: `GET /urls/{id}`; si 404 y `allow_submit`, `POST /urls` + polling
  a `/analyses/{id}` (4 intentos × 3 s). Solo el **primer enlace** puede disparar escaneo nuevo.
  Devuelve `vt_malicious`, `vt_suspicious`, `vt_harmless`, `vt_undetected`.
- **urlscan.io implementado pero inactivo**: `check_urlscan()` se activa solo si existe
  `URLSCAN_API_KEY`. Hoy vacío (el usuario indicó que urlscan está en mantenimiento).

## 7. Variables de entorno
- Plantilla sin secretos: `.env.example`. Real: `.env` (gitignored). Ambos con las mismas 8 variables.
- Variables: `API_ID`, `API_HASH`, `APP_SECRET` (firma cookies), `INTERNAL_API_TOKEN` (auth 01↔05),
  `VT_API_KEY`, `URLSCAN_API_KEY`, `TELEGRAM_BOT_TOKEN` + `ALERT_CHAT_ID` (alertas opcionales).
- La cuenta del propietario (correo/contraseña) se crea **en la web** (`register_owner`), NO en `.env`.
- Producción: `compose.yml` inyecta variables explícitas con interpolación `${VAR:-default}` desde `.env`.
- `VERSION` y `GITHUB_REPO` viven en `main.py` (no en `.env`); `VERSION` se bumpa manual al publicar release.

## 8. Cómo ejecutar / probar
- Validar Compose: `docker compose config -q`.
- Construir: `docker compose build`.
- Levantar: `docker compose up -d` (panel en `http://127.0.0.1:8004` por defecto).
- Estado/logs: `docker compose ps` / `docker compose logs -f`.
- Detener: `docker compose down` (conserva datos en `./data`).
- Reverse proxy opcional: `docker compose --profile proxy up -d`.
- Validar JS: `node --check <archivo>.js` (Node v24 instalado).
- Validar Python: `python3 -m py_compile <archivo>.py`.
- Validar script del modelo: `bash -n scripts/download-model.sh`.

## 9. Cambios importantes hechos (histórico)
- Fix `apps/01-gestor-mensajes/main.py`: `ROOT_DIR = APP_DIR.parents[1]` provocaba `IndexError`
  al montar en `/app`; luego 01 fue reescrito como worker (ya no hace ese cálculo de monorepo).
- `compose.yml`: 01 pasó a worker (sin web), se añadió `05-control-plane`, nginx sin static.
- Creado `infra/nginx/conf/default.conf` (proxy total a `05-control-plane:8004`).
- Añadido soporte VT submit/poll y placeholder urlscan.
- Fix secuencia de login en JS y panel admin.
- Limpieza de configuración (2026-12): nginx comentado en `compose.yml` (05 expone `8004` directo);
  `frontend_net` (red sin uso) eliminada; `.env`/`.env.example` depurados (fuera `BOT_TOKEN`, vars `N8N_*`,
  proxies, `DOMAIN_NAME`, `GOOGLE_CLIENT_ID`, `ADMIN_EMAIL`/`ADMIN_PASSWORD`); `SECRET_TOKEN_N8N` renombrado
  a `APP_SECRET` + `INTERNAL_API_TOKEN`. README reescrito con tabla de variables y nota de "no gmail en `.env`".
- Carpeta `legacy/` (standalone SpearGuard) **eliminada**: sus scripts de entrenamiento estaban rotos
  (importaban `core.db`, `storage.*`, `model.*` inexistentes en legacy y dependían de pandas/datasets/sklearn).
  En su lugar, el README añadió "3.1 ¿Reentrenar el modelo? (teoría)".
- Marca de agua GitHub (`github.com/marcol016`) fija abajo-derecha en las 3 páginas (`styles.css` + anchor
  en `index.html`, `login.html`, `dashboard.html`) y enlace en el footer de `index.html`.
- Comprobación de actualizaciones: `GET /api/version` (backend) + fila "Versión/Actualización" en la pestaña
  "Sistema" (`admin.js`). Publicado en GitHub: commit `2be05e2` + tag `v2.1.0` (versión actual `2.1.0`).

## 10. Pruebas end-to-end ya verificadas (Docker test)
- Web root/login 200; `local_login`, `check_user`, `/api/metricas`, `/auth/me`.
- Admin: login, métricas/usuarios/alertas, `crear_administrador` (403 sin sesión).
- `/webhook/telegram` phishing → PELIGROSO 1.0.
- `/webhook/attachment/scan` PE renombrado → PELIGROSO 0.85 `deleted:true`; `.exe` y oversize OK.
- `/orchestrate` texto+URL+archivo → PELIGROSO 0.85.
- `/api/health/services` → 01/02/03/05 `true`.
- VT: `example.com` devuelve `vt_harmless`/`vt_undetected` en `urls.details` (integrado real).
- Dashboard: `/api/eventos` y `/api/reportes` filtran por usuario (otro usuario ve 0); SSE `/api/stream`
  entrega el evento tras `POST /webhook/telegram`; `/api/eventos` sin sesión → 401.
- Compose real valida OK.

## 11. Caveats / pendientes
- **urlscan.io**: esperando fin de mantenimiento; solo poner la clave en `.env`.
- Telegram real no probado en test por falta de `env_file` (en producción sí lo tiene).
- Herramienta **standalone SpearGuard** (CLI, generación, entrenamiento, bot de Telegram) fue
  **eliminada** (carpeta `legacy/` borrada). El pipeline solo usa `api/`, `core/{engine,types,rules,preprocessor}`,
  `model/{classifier,embeddings,vector_bank}` y `storage/`.
- `optimizer.pt` (658 MB) fue **borrado**; el modelo carga desde `checkpoint-75/model.safetensors`.
- `apps/05-control-plane/data/` guarda estado (SQLite `teleshield.db`) en runtime; hay backup previo
  en `data/backup-20261207-171430/` (conservado).
- Windows PowerShell: evitar emojis en prints de Python (cp1252). Usar `[OK]`/`[WARN]`.

## 12. Convenciones
- Código Python: FastAPI async, `httpx.AsyncClient`, respuestas JSON planas.
- No agregar comentarios innecesarios; seguir estilo existente.
- No commitear sin pedir. `.env` nunca se commitea.
- Idioma de UI/docs: español.
