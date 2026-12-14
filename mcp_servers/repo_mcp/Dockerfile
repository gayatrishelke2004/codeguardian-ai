# repo-mcp - build from the repository root:
#   docker build -f mcp_servers/repo_mcp/Dockerfile -t repo-mcp:dev .        or        az acr build -r $ACR -t repo-mcp:$TAG -f mcp_servers/repo_mcp/Dockerfile .
FROM python:3.11-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PORT=8000 WORK_ROOT=/work STATE_DIR=/data/state REPORT_DIR=/data/reports
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/*
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY common ./common
COPY rag ./rag
COPY mcp_servers ./mcp_servers
COPY services ./services
RUN useradd -m -u 10001 appuser && mkdir -p /work /data && chown -R appuser /app /work /data
USER appuser
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import socket;socket.create_connection(('localhost', 8000), 3)"
CMD ["python", "-m", "mcp_servers.repo_mcp.server"]
