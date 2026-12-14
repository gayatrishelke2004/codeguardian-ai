"""Structured JSON logging with a correlation id (scan_id) carried across services.

If APPLICATIONINSIGHTS_CONNECTION_STRING is set and azure-monitor-opentelemetry is
installed, traces and logs are exported to Application Insights.
"""

from __future__ import annotations

import contextvars
import json
import logging as _logging
import os
import sys
import time

correlation_id: contextvars.ContextVar[str] = contextvars.ContextVar("correlation_id", default="-")
_configured = False


class _JsonFormatter(_logging.Formatter):
    def format(self, record: _logging.LogRecord) -> str:
        data = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(record.created)),
            "level": record.levelname,
            "logger": record.name,
            "scan_id": correlation_id.get(),
            "msg": record.getMessage(),
        }
        if record.exc_info:
            data["exc"] = self.formatException(record.exc_info)[-2000:]
        extra = getattr(record, "extra_fields", None)
        if extra:
            data.update(extra)
        return json.dumps(data, default=str)


def setup(service: str) -> _logging.Logger:
    global _configured
    if not _configured:
        handler = _logging.StreamHandler(sys.stdout)
        handler.setFormatter(_JsonFormatter())
        root = _logging.getLogger()
        root.handlers[:] = [handler]
        root.setLevel(os.environ.get("LOG_LEVEL", "INFO"))
        # Azure SDK request/response logging is very noisy at INFO; keep only warnings and errors
        for noisy in (
            "azure",
            "azure.core.pipeline.policies.http_logging_policy",
            "azure.cosmos",
            "azure.identity",
            "httpx",
            "httpx2",
            "openai",
            "urllib3",
        ):
            _logging.getLogger(noisy).setLevel(os.environ.get("AZURE_LOG_LEVEL", "WARNING"))
        if os.environ.get("APPLICATIONINSIGHTS_CONNECTION_STRING"):
            try:
                from azure.monitor.opentelemetry import configure_azure_monitor

                configure_azure_monitor(logger_name="codeguardian")
            except Exception as exc:  # pragma: no cover - optional dependency
                root.warning("App Insights not configured: %s", exc)
        _configured = True
    return _logging.getLogger(f"codeguardian.{service}")


def log_event(logger: _logging.Logger, msg: str, **fields) -> None:
    """Log a metric-style event (scan duration, tokens, findings by severity...)."""
    logger.info(msg, extra={"extra_fields": fields})
