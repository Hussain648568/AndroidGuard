FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app

WORKDIR /app

COPY requirements.txt ./requirements.txt
COPY fallback_analyzer/requirements.txt ./fallback_requirements.txt
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt -r fallback_requirements.txt

COPY api/ ./api/
COPY fallback_analyzer/ ./fallback_analyzer/
COPY dynamic_auditor/ ./dynamic_auditor/
COPY scripts/ ./scripts/
COPY android_app/app/src/main/assets/threat_intelligence.json ./android_app/app/src/main/assets/threat_intelligence.json

RUN mkdir -p /app/runs/uploads /app/runs/reports /app/runs/cache

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/api/v1/dashboard/summary', timeout=3)" || exit 1

CMD ["uvicorn", "api.main:app", "--host", "0.0.0.0", "--port", "8080"]
