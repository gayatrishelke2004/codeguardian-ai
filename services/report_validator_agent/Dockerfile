# report-validator-agent - build from the repository root:
#   docker build -f services/report_validator_agent/Dockerfile -t report-validator-agent:dev .        or        az acr build -r $ACR -t report-validator-agent:$TAG -f services/report_validator_agent/Dockerfile .
FROM python:3.11-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PORT=8000 WORK_ROOT=/work STATE_DIR=/data/state REPORT_DIR=/data/reports
WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY common ./common
COPY rag ./rag
COPY mcp_servers ./mcp_servers
COPY services ./services
RUN useradd -m -u 10001 appuser && mkdir -p /work /data && chown -R appuser /app /work /data
USER appuser
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request;urllib.request.urlopen('http://localhost:8000/health')"
CMD ["uvicorn", "services.report_validator_agent.main:app", "--host", "0.0.0.0", "--port", "8000"]
