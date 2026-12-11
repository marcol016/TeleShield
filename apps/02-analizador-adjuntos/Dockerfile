# syntax=docker/dockerfile:1.7

FROM python:3.12-slim AS builder

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY apps/02-analizador-adjuntos/requirements2.txt ./requirements.txt
RUN --mount=type=cache,target=/root/.cache/pip \
    pip install --prefix=/install -r requirements.txt


FROM python:3.12-slim AS runtime

LABEL org.opencontainers.image.title="TeleShield 02-analizador-adjuntos" \
      org.opencontainers.image.description="Analizador de adjuntos (ClamAV + heuristicas) de TeleShield" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN groupadd --gid 1000 appuser \
    && useradd --uid 1000 --gid 1000 --create-home --shell /usr/sbin/nologin appuser \
    && mkdir -p /app \
    && chown -R appuser:appuser /app

COPY --from=builder /install /usr/local
COPY apps/02-analizador-adjuntos/ /app/

WORKDIR /app
USER appuser

EXPOSE 8001

CMD ["python", "main.py"]
