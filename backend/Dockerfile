FROM golang:1.23-alpine AS gitleaks-builder
RUN CGO_ENABLED=0 go install github.com/zricethezav/gitleaks/v8@v8.24.2

FROM ghcr.io/aquasecurity/trivy:0.58.1-amd64 AS trivy-builder

FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates git && rm -rf /var/lib/apt/lists/*
COPY --from=gitleaks-builder /go/bin/gitleaks /usr/local/bin/gitleaks
COPY --from=trivy-builder /usr/local/bin/trivy /usr/local/bin/trivy
WORKDIR /app
COPY requirements.txt requirements-scanners.txt ./
RUN pip install --no-cache-dir -r requirements.txt -r requirements-scanners.txt
COPY app ./app
COPY rules ./rules
COPY migrations ./migrations
COPY alembic.ini ./alembic.ini
RUN semgrep --version && bandit --version && gitleaks version && trivy --version && ruff --version && radon --version
RUN useradd --create-home --uid 10001 appuser && mkdir -p /workspace /data && chown -R appuser:appuser /workspace /data /app
USER appuser
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
