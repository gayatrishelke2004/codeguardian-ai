# analysis-mcp - build from the repository root:
#   docker build -f mcp_servers/analysis_mcp/Dockerfile -t analysis-mcp:dev .        or        az acr build -r $ACR -t analysis-mcp:$TAG -f mcp_servers/analysis_mcp/Dockerfile .
FROM python:3.11-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PORT=8000 WORK_ROOT=/work STATE_DIR=/data/state REPORT_DIR=/data/reports
WORKDIR /app
COPY requirements.txt requirements-analysis.txt ./
RUN pip install --no-cache-dir -r requirements.txt -r requirements-analysis.txt
# semgrep in an isolated virtualenv so its dependencies cannot clash with the service's
RUN python -m venv /opt/semgrep && /opt/semgrep/bin/pip install --no-cache-dir semgrep==1.189.0 \
    && ln -s /opt/semgrep/bin/semgrep /usr/local/bin/semgrep
# gitleaks binary (pin the version; verify the latest release tag on github.com/gitleaks/gitleaks)
ARG GITLEAKS_VERSION=8.28.0
ADD https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz /tmp/gl.tgz
RUN tar -xzf /tmp/gl.tgz -C /usr/local/bin gitleaks && rm /tmp/gl.tgz && gitleaks version
COPY common ./common
COPY rag ./rag
COPY mcp_servers ./mcp_servers
COPY services ./services
RUN useradd -m -u 10001 appuser && mkdir -p /work /data && chown -R appuser /app /work /data
USER appuser
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import socket;socket.create_connection(('localhost', 8000), 3)"
CMD ["python", "-m", "mcp_servers.analysis_mcp.server"]
