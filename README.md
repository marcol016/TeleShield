# TeleShield (STACPP)

> Plataforma personal de detección y mitigación de **phishing en Telegram**.

TeleShield intercepta los mensajes y adjuntos que llegan a tu cuenta de Telegram, calcula el
riesgo de cada uno combinando **NLP (DistilBERT)**, **heurísticas de URL** (reputación con
VirusTotal) y **análisis de archivos** (ClamAV), y aplica la mitigación automática
(borrar el mensaje o generar una alerta). Todo se gestiona desde **un único panel web**,
pensado para uso personal / un solo usuario.

![Pantalla principal de TeleShield](assets/screenshot.png)

---

## ¿Qué es?

Es un escudo perimetral para Telegram compuesto por microservicios locales que corren en
Docker. No depende de servicios cloud obligatorios: todo (motor de detección, modelo de IA,
base de datos y panel web) vive en un solo host.

- **Detección de phishing por texto**: modelo DistilBERT fine-tuneado + similitud semántica
  con un banco de patrones de estafas conocidas (premios falsos, bloqueo de cuenta, captchas
  fraudulentos, suplantación, etc.).
- **Análisis de URLs**: heurísticas (IP literal, TLD sospechosos, sin HTTPS, keywords) +
  reputación con **VirusTotal v3**. Incluye integración con **urlscan.io** (implementada, pero
  inactiva hasta configurar `URLSCAN_API_KEY`).
- **Análisis de adjuntos**: extensión prohibida, límite de peso y escaneo con **ClamAV**.
- **Mitigación automática**: borra el mensaje malicioso y envía alertas por bot de Telegram.
- **Panel único**: actividad en tiempo real (SSE), reportes, registro de amenazas con export
  CSV y menú personal (cuenta, imágenes, aspecto retro y sistema).

---

## Arquitectura

```
Navegador → 127.0.0.1:8004  (05-control-plane: panel web + API)
                ├─ 01-gestor-mensajes:8000    (worker Telethon)
                ├─ 02-analizador-adjuntos:8001 (ClamAV + heurísticas)
                └─ 03-detector-phishing:8002   (DistilBERT)
```

| Servicio | Puerto interno | Rol |
|----------|:--------------:|-----|
| `05-control-plane` | 8004 | Login/sesión, orquestación del flujo y portal web (único puerto publicado, en `127.0.0.1`) |
| `01-gestor-mensajes` | 8000 | Captura mensajes/adjuntos de Telegram y los reenvía al plano de control |
| `02-analizador-adjuntos` | 8001 | Heurística de archivos + cliente ClamAV |
| `03-detector-phishing` | 8002 | NLP (DistilBERT) + banco de vectores de patrones |
| `clamav-service` | 3310 | Motor antivirus |
| `nginx` (perfil `proxy`, opcional) | 80 | Reverse proxy de borde + bloqueo de `/webhook/*` |

**Redes y exposición:**

- Solo `05-control-plane` publica un puerto al host, y por defecto **solo en `127.0.0.1`**
  (configurable con `BIND_IP`). El resto de servicios son internos a la red `backend_net`.
- `backend_net` es una red `bridge` normal (no `internal`) porque `01`, `05` y `clamav`
  necesitan salida a Internet (Telegram, VirusTotal, GitHub, firmas de ClamAV).
- `nginx` está bajo el **perfil `proxy`** y no arranca por defecto.

---

## Requisitos

- **Docker** (con BuildKit, incluido en Docker ≥ 23) y **Docker Compose V2** (`docker compose`).
- Una cuenta de Telegram con credenciales de API (`API_ID` / `API_HASH`) en
  [my.telegram.org](https://my.telegram.org).
- (Opcional) clave de **VirusTotal** en [virustotal.com](https://www.virustotal.com).
- (Opcional) clave de **urlscan.io** en [urlscan.io](https://urlscan.io).

---

## Inicio rápido (local)

### 1. Clonar el repositorio

```bash
git clone https://github.com/marcol016/TeleShield.git teleshield
cd teleshield
```

### 2. Configurar el entorno

```bash
cp .env.example .env          # Linux/macOS
# Copy-Item .env.example .env # PowerShell
```

Edita `.env` (mínimo: `API_ID`, `API_HASH` y, recomendado, `APP_SECRET` e `INTERNAL_API_TOKEN`).
Genera los secretos aleatorios con:

```bash
openssl rand -hex 32                                   # Linux/macOS
```

```powershell
-join ((1..32 | ForEach-Object { '{0:x2}' -f (Get-Random -Max 256) }))   # PowerShell
```

> **No pongas tu correo ni tu contraseña en el `.env`.** La cuenta del propietario
> (correo + contraseña) se crea desde la propia **web** la primera vez que la abres.

### 3. (Opcional pero recomendado) Descargar el modelo NLP

El detector usa un checkpoint DistilBERT fine-tuneado (`marco16/spear-phishing`). Colócalo en
`apps/03-detector-phishing/checkpoint-75/` **antes de construir** la imagen:

```bash
pip install -U "huggingface_hub[cli]" transformers

huggingface-cli download marco16/spear-phishing \
  --local-dir apps/03-detector-phishing/checkpoint-75

python -c "from transformers import AutoTokenizer; \
  AutoTokenizer.from_pretrained('distilbert-base-multilingual-cased') \
  .save_pretrained('apps/03-detector-phishing/checkpoint-75')"
```

> Si no está el checkpoint, el detector sigue funcionando con heurísticas + similitud
> semántica (solo pierde la señal del clasificador DistilBERT).

### 4. Construir y levantar

```bash
docker compose up -d --build
```

Abre **http://localhost:8004** (o el valor de `APP_PORT`). En el primer acceso la web te pedirá
crear la cuenta del propietario y, después, vincular tu Telegram con el código que envía la app.

---

## Variables de entorno (`.env.example`)

| Variable | Obligatoria | Valor por defecto | Descripción |
|----------|:-----------:|-------------------|-------------|
| `BIND_IP` | No | `127.0.0.1` | Interfaz del host donde se publica el panel. `0.0.0.0` lo expone a la red. |
| `APP_PORT` | No | `8004` | Puerto del host para el panel web. |
| `HTTP_PORT` | No | `8080` | Puerto del host para `nginx` (perfil `proxy`). |
| `API_ID` | Sí* | — | Id de la API de Telegram. *Necesario para capturar mensajes. |
| `API_HASH` | Sí* | — | Hash de la API de Telegram. |
| `APP_SECRET` | Recomendado | — | Clave aleatoria que firma las cookies de sesión. Vacía = sesiones efímeras. |
| `INTERNAL_API_TOKEN` | Recomendado | — | Token compartido entre `01` y `05` para los endpoints internos. |
| `ADMIN_EMAIL` | No | `admin@teleshield.local` | Correo del admin inicial si defines contraseña. |
| `ADMIN_PASSWORD` | No | — | Si se define, crea un admin inicial en el arranque. |
| `VT_API_KEY` | No | — | Clave de VirusTotal para reputación de URLs. |
| `URLSCAN_API_KEY` | No | — | Clave de urlscan.io (integración inactiva; dejar vacío). |
| `TELEGRAM_BOT_TOKEN` | No | — | Token de bot de @BotFather para alertas. |
| `ALERT_CHAT_ID` | No | — | Chat destino de las alertas. |
| `RISK_DELETE_THRESHOLD` | No | `0.65` | Umbral de riesgo (0-1) para mitigar como PELIGROSO. |
| `LIMITE_PESO_MB` | No | `20` | Tamaño máximo de adjunto analizado (MB). |
| `USE_TRANSFORMERS` | No | `false` | Embeddings pesados (`true`) o vectorizador ligero (`false`). |
| `USE_PROXIES` | No | `false` | Rotación de proxies Webshare. |
| `WEBSHARE_API_URL` | No | — | URL de la lista de proxies Webshare. |
| `CLAMAV_HOST` | No | `clamav-service` | Host interno de ClamAV. |
| `CLAMAV_PORT` | No | `3310` | Puerto interno de ClamAV. |
| `CORS_ORIGINS` | No | — | Orígenes permitidos por CORS, separados por coma. |
| `GOOGLE_CLIENT_ID` | No | — | Client ID de Google si usas login con Google. |
| `APP_VERSION` | No | `2.1.0` | Versión mostrada en el panel / comprobación de updates. |
| `GITHUB_REPO` | No | `marcol016/TeleShield` | Repo consultado para comprobar la última release. |

---

## Datos persistentes y permisos

Los datos se guardan en carpetas **bind-mount** del host (fáciles de respaldar):

```
data/gestor/         # estado del worker y sesiones (01)
data/detector/       # base SQLite del detector (03)
data/control-plane/  # base SQLite de cuentas/eventos (05)
```

Las carpetas ya existen en el repo con `.gitkeep`. Los contenedores corren como usuario
**no-root `1000:1000`**. En Linux, si tu usuario no es `1000`, ajusta los permisos:

```bash
sudo chown -R 1000:1000 data
```

ClamAV usa un **volumen nombrado** (`clamav_data`) para su base de firmas.

---

## Gestión rápida

```bash
docker compose ps                         # estado y salud de los contenedores
docker compose logs -f 05-control-plane   # logs del plano de control
docker compose logs -f                    # todos los logs
docker compose up -d --build              # reconstruir y actualizar
docker compose down                       # detener (conserva datos)
docker compose down -v                    # detener y borrar volúmenes (¡incluye ClamAV!)
```

### Reverse proxy opcional (nginx)

```bash
docker compose --profile proxy up -d --build
```

Publica el panel en `http://127.0.0.1:8080` (o `HTTP_PORT`) y bloquea `/webhook/*` y
`/orchestrate` en el borde. Requiere `05-control-plane` healthy.

### ¿Reentrenar el modelo? (teoría)

No necesitas reentrenar para el uso normal: el detector ya aprende de tus confirmaciones en el
panel (el **feedback** indexa patrones nuevos en el banco de vectores al instante).

Si quisieras **fine-tuning** con datos propios:

1. Juntar ejemplos etiquetados (`texto`, `label`: 0 legítimo / 1 phishing) en CSV/JSON.
2. Reentrenar con `Transformers` + `Trainer` (aprox. 3-5 épocas, `learning_rate 2e-5`,
   `batch_size 4`), partiendo de `distilbert-base-multilingual-cased` o del propio `checkpoint-75`.
3. Evaluar con `precision`/`recall`/`F1` y guardar el nuevo checkpoint en
   `apps/03-detector-phishing/checkpoint-75/`.

> Es opcional y solo tiene sentido con un volumen de ejemplos etiquetados razonable.

---

## Notas de seguridad

- El único puerto publicado se enlaza a `127.0.0.1` por defecto; no se exponen APIs internas.
- Los contenedores corren como usuario no-root, con `read_only` y `tmpfs` para `/tmp`
  (los datos van a volúmenes dedicados).
- `.env` y las bases de datos están en `.gitignore`; nunca se versionan.
- Endpoints internos (`/webhook/*`, `/orchestrate`) exigen `INTERNAL_API_TOKEN`.

---

## Autor

**Marco Pillaca Benito** — autor y desarrollador de TeleShield.

| | |
|---|---|
| GitHub | [@marcol016](https://github.com/marcol016) |
| Repositorio | [marcol016/TeleShield](https://github.com/marcol016/TeleShield) |
