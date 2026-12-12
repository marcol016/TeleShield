# syntax=docker/dockerfile:1.7

FROM python:3.12-slim AS builder

ARG TARGETARCH

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY apps/03-detector-phishing/requirements3.txt ./requirements.txt
RUN --mount=type=cache,target=/root/.cache/pip \
    pip install --prefix=/install -r requirements.txt

RUN --mount=type=cache,target=/root/.cache/pip \
    if [ "$TARGETARCH" = "arm64" ]; then \
        pip install --prefix=/install torch ; \
    else \
        pip install --prefix=/install --index-url https://download.pytorch.org/whl/cpu torch ; \
    fi


FROM python:3.12-slim AS runtime

LABEL org.opencontainers.image.title="TeleShield 03-detector-phishing" \
      org.opencontainers.image.description="Detector NLP (DistilBERT + heuristicas) de TeleShield" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONPATH=/app \
    HOME=/tmp \
    HF_HOME=/tmp/hf \
    TRANSFORMERS_CACHE=/tmp/hf

RUN groupadd --gid 1000 appuser \
    && useradd --uid 1000 --gid 1000 --create-home --shell /usr/sbin/nologin appuser \
    && mkdir -p /app /data \
    && chown -R appuser:appuser /app /data

COPY --from=builder /install /usr/local
COPY apps/03-detector-phishing/ /app/
COPY docker/entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod +x /usr/local/bin/docker-entrypoint.sh

WORKDIR /data
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]

EXPOSE 8002

CMD ["python", "/app/api/main.py"]
