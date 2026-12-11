# syntax=docker/dockerfile:1.7

FROM python:3.12-slim AS builder

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY apps/05-control-plane/requirements.txt ./requirements.txt
RUN --mount=type=cache,target=/root/.cache/pip \
    pip install --prefix=/install -r requirements.txt


FROM python:3.12-slim AS runtime

LABEL org.opencontainers.image.title="TeleShield 05-control-plane" \
      org.opencontainers.image.description="Panel web, API y orquestador de TeleShield" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    STATIC_DIR=/webs \
    DATA_DIR=/data \
    HOME=/tmp

RUN groupadd --gid 1000 appuser \
    && useradd --uid 1000 --gid 1000 --create-home --shell /usr/sbin/nologin appuser \
    && mkdir -p /app /data /webs \
    && chown -R appuser:appuser /app /data /webs

COPY --from=builder /install /usr/local
COPY apps/05-control-plane/ /app/
COPY web/stacpp/static/ /webs/
COPY docker/entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod +x /usr/local/bin/docker-entrypoint.sh

WORKDIR /app
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]

EXPOSE 8004

CMD ["python", "main.py"]
