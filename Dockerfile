FROM python:3.12-slim

ARG INSTALL_NEURAL=0

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    GATENX_HOST=0.0.0.0 \
    THREAT_INTEL_HOST=127.0.0.1 \
    SCANNER_HOST=0.0.0.0 \
    DASHBOARD_HOST=127.0.0.1 \
    GATENX_DATA_DIR=/data \
    GATENX_LOG_DIR=/data/logs \
    GATENX_CA_DIR=/data/ca

RUN apt-get update \
    && apt-get install -y --no-install-recommends openssl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY pyproject.toml README.md LICENSE NOTICE requirements.txt requirements-onnx.txt ./
COPY gatenx ./gatenx
COPY policies ./policies

RUN if [ "$INSTALL_NEURAL" = "1" ]; then \
        pip install --no-cache-dir -r requirements.txt; \
    elif [ "$INSTALL_NEURAL" = "onnx" ]; then \
        pip install --no-cache-dir -r requirements-onnx.txt; \
    fi \
    && pip install --no-cache-dir --no-deps .

RUN useradd -m -u 10001 gatenx \
    && mkdir -p /data/logs /data/ca /app/logs \
    && chown -R gatenx:gatenx /app /data /home/gatenx

USER gatenx

VOLUME ["/data"]
EXPOSE 8888 9097 9098 9099

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:9099/health', timeout=2)" || exit 1

CMD ["python", "-m", "gatenx", "--host", "0.0.0.0", "--with-scanner"]
