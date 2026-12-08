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
Internet → nginx:80 → 05-control-plane:8004
                        ├─ 01-gestor-mensajes:8000   (worker Telethon)
                        ├─ 02-analizador-adjuntos:8001 (ClamAV)
                        └─ 03-detector-phishing:8002  (DistilBERT)
```

| Servicio | Puerto | Rol |
|----------|--------|-----|
| `01-gestor-mensajes` | 8000 | Captura mensajes/adjuntos de Telegram y los reenvía al plano de control |
| `02-analizador-adjuntos` | 8001 | Heurística de archivos + ClamAV |
| `03-detector-phishing` | 8002 | NLP (DistilBERT) + banco de vectores de patrones |
| `05-control-plane` | 8004 | Login/sesión, orquestación del flujo y portal web |
| `clamav-service` | 3310 | Motor antivirus |
| `nginx` | 80 | Proxy inverso (único punto público) |

### ¿Por qué nginx?

Aunque `05-control-plane` ya sirve el panel web y protege la ingesta con un token interno,
`nginx` cumple tres funciones en este proyecto:

1. **Borde de seguridad**: bloquea en la puerta cualquier petición externa a `/webhook/*` y
   `/orchestrate` (devuelve `403`). Es defensa en profundidad: el token interno (`INTERNAL_API_TOKEN`)
   sigue siendo la última barrera, pero nginx rechaza el tráfico de internet antes de que toque la app.
2. **Límite de subida**: `client_max_body_size 25m` corta adjuntos gigantes antes de procesarlos
   (respaldo del `LIMITE_PESO_MB` del propio plano de control).
3. **Punto público + HTTPS**: expone el puerto `80` y es el lugar natural donde se colocaría el
   certificado TLS si algún día se publica el panel a internet.

> Para un uso **local en un solo host** es opcional (podrías exponer el `05` en el puerto 80 y
> prescindir de nginx), pero se recomienda dejarlo como capa de seguridad y para facilitar HTTPS
> en el futuro.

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

Edita `.env` y completa al menos:

```env
API_ID=tu_api_id
API_HASH=tu_api_hash
SECRET_TOKEN_N8N=una_clave_larga_y_aleatoria
ADMIN_EMAIL=tu_correo@ejemplo.com
ADMIN_PASSWORD=tu_password_admin
VT_API_KEY=tu_clave_virustotal        # opcional
```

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

### 4. Levantar los servicios

```bash
docker compose up -d --build
```

---

## Uso

1. Abre `http://localhost` (o tu dominio).
2. Inicia sesión con el correo y contraseña que pusiste en `.env`.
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

**Marco Pillaca Benito**
