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
Docker. No depende de servicios cloud: todo (motor de detección, modelo de IA, base de
datos y panel web) vive en un solo host.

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
Internet → 05-control-plane:8004  (panel web + API, expuesto en localhost:8004)
              ├─ 01-gestor-mensajes:8000   (worker Telethon)
              ├─ 02-analizador-adjuntos:8001 (ClamAV)
              └─ 03-detector-phishing:8002  (DistilBERT)
```

| Servicio | Puerto | Rol |
|----------|--------|-----|
| `01-gestor-mensajes` | 8000 | Captura mensajes/adjuntos de Telegram y los reenvía al plano de control |
| `02-analizador-adjuntos` | 8001 | Heurística de archivos + ClamAV |
| `03-detector-phishing` | 8002 | NLP (DistilBERT) + banco de vectores de patrones |
| `05-control-plane` | 8004 | Login/sesión, orquestación del flujo y portal web (expuesto en `localhost:8004`) |
| `clamav-service` | 3310 | Motor antivirus |

### ¿Y nginx?

El servicio `nginx` está **deshabilitado por defecto** en `compose.yml` (comentado). Para un uso
local en un solo host no hace falta: el `05-control-plane` ya sirve el panel web y expone el puerto
`8004`. Solo necesitarías habilitarlo (y configurar `infra/nginx/conf/default.conf`) si algún día
publicas el panel con un **dominio propio** y quieres HTTPS o bloquear `/webhook/*` y `/orchestrate`
en el borde.

---

## Requisitos

- **Docker** y **Docker Compose** (v2).
- Una cuenta de Telegram con credenciales de API (`API_ID` / `API_HASH`) en
  [my.telegram.org](https://my.telegram.org).
- (Opcional) clave de **VirusTotal** para la reputación de URLs en
  [virustotal.com](https://www.virustotal.com).
- (Opcional) clave de **urlscan.io** en [urlscan.io](https://urlscan.io). La integración ya está
  en el código, pero queda **inactiva** hasta que configures `URLSCAN_API_KEY` en el `.env`.

---

## Instalación

### 1. Clonar el repositorio

```bash
git clone https://github.com/marcol016/TeleShield.git teleshield
cd teleshield
```

### 2. Configurar el entorno

```bash
cp .env.example .env
```

Edita `.env`. Variables y para qué sirve cada una:

| Variable | Obligatoria | Descripción |
|----------|:-----------:|-------------|
| `API_ID` | Sí | Id de la API de Telegram (en [my.telegram.org](https://my.telegram.org)). Identifica tu app. |
| `API_HASH` | Sí | Hash de la API de Telegram (en [my.telegram.org](https://my.telegram.org)). |
| `APP_SECRET` | Recomendado | Clave aleatoria que firma las cookies de sesión del panel. Si la dejas vacía, las sesiones se invalidan al reiniciar. |
| `INTERNAL_API_TOKEN` | Recomendado | Contraseña interna compartida entre el worker (`01`) y el plano de control (`05`) para autenticar `/webhook/*` y `/orchestrate`. Debe ser la misma en ambos. |
| `VT_API_KEY` | No | Clave de VirusTotal para la reputación de URLs. Sin ella, solo se usan las heurísticas. |
| `URLSCAN_API_KEY` | No | Clave de urlscan.io (integración implementada, actualmente en mantenimiento; déjala vacía). |
| `TELEGRAM_BOT_TOKEN` | No | Token de un bot de Telegram (creado con **@BotFather**) para recibir alertas. Solo hace falta si quieres alertas. |
| `ALERT_CHAT_ID` | No | Id del chat de Telegram donde se envían las alertas. Se usa junto a `TELEGRAM_BOT_TOKEN`. |

Genera los valores aleatorios de `APP_SECRET` e `INTERNAL_API_TOKEN` con, por ejemplo:

```bash
openssl rand -hex 32   # Linux/macOS
```

```powershell
-join ((1..32 | ForEach-Object { '{0:x2}' -f (Get-Random -Max 256) }))   # PowerShell
```

> **No pongas tu correo ni tu contraseña en el `.env`.** La cuenta del propietario
> (correo + contraseña) se crea desde la propia **web** la primera vez que la abres,
> una vez levantado el proyecto con Docker (ver [Uso](#uso)).

### 3. Descargar el modelo NLP

El detector usa un checkpoint DistilBERT fine-tuneado (`marco16/spear-phishing`). Descárgalo
y colócalo en `apps/03-detector-phishing/checkpoint-75/`:

```bash
pip install -U "huggingface_hub[cli]" transformers

# Checkpoint del modelo (config.json + model.safetensors)
huggingface-cli download marco16/spear-phishing \
  --local-dir apps/03-detector-phishing/checkpoint-75

# Tokenizer multilingüe (se guarda en la misma carpeta)
python -c "from transformers import AutoTokenizer; \
  AutoTokenizer.from_pretrained('distilbert-base-multilingual-cased') \
  .save_pretrained('apps/03-detector-phishing/checkpoint-75')"
```

> Si el modelo no está, el detector sigue funcionando con heurísticas + similitud semántica
> (solo pierde la señal del clasificador DistilBERT).

### 3.1 ¿Reentrenar el modelo? (teoría)

No necesitas reentrenar para el uso normal: el detector ya aprende de tus confirmaciones en el
panel (el **feedback** indexa patrones nuevos en el banco de vectores al instante, sin tocar la red).

Si quisieras **fine-tuning** con datos propios, el enfoque sería:

1. Juntar ejemplos etiquetados (`texto`, `label`: 0 legítimo / 1 phishing) en CSV/JSON.
2. Reentrenar el clasificador con `Transformers` + `Trainer` (aprox. 3-5 épocas, `learning_rate 2e-5`,
   `batch_size 4`), partiendo de `distilbert-base-multilingual-cased` o del propio `checkpoint-75`.
3. Evaluar con `precision`/`recall`/`F1` sobre un split de test y guardar el nuevo checkpoint en
   `apps/03-detector-phishing/checkpoint-75/`.

> Es opcional y solo tiene sentido con un volumen de ejemplos etiquetados razonable.

### 4. Levantar los servicios

```bash
docker compose up -d --build
```

---

## Uso

1. Abre `http://localhost:8004` (o tu dominio si habilitaste nginx).
2. En el **primer acceso** la web te pedirá crear la cuenta del propietario (correo +
   contraseña). Después inicia sesión con esos datos.
3. Vincula tu cuenta de Telegram: el sistema te pedirá un **código** que Telegram envía a tu
   app; introdúcelo (y la contraseña 2FA si aplica).
4. Desde el **panel único** podrás ver:
   - El estado de los servicios y el flujo de automatización en vivo.
   - La actividad en tiempo real (con botones *Confirmar phishing* / *Falsa alarma* que
     alimentan el aprendizaje del modelo).
   - Los reportes y el registro de amenazas (exportable a CSV).
   - El menú personal (tu cuenta/escudo, imágenes, aspecto retro y sistema).

### Gestión rápida

```bash
docker compose ps               # estado de los contenedores
docker compose logs -f 05-control-plane   # logs del plano de control
docker compose down             # detener todo
```

---

## Autor

**Marco Pillaca Benito** — autor y desarrollador de TeleShield.

| | |
|---|---|
| GitHub | [@marcol016](https://github.com/marcol016) |
| Repositorio | [marcol016/TeleShield](https://github.com/marcol016/TeleShield) |
