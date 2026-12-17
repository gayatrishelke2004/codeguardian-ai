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
        for key in getattr(record, "cg_keys", ()) or ():
            data[key.removeprefix("cg_")] = getattr(record, key, None)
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
        from common import telemetry

        root.addHandler(telemetry.ErrorCountingHandler())
        telemetry.start_metrics_server()
        # cloud_RoleName in App Insights (one node per service on the Application map). Compose and
        # deploy.sh set OTEL_SERVICE_NAME per container; the first setup() name is the fallback.
        os.environ.setdefault("OTEL_SERVICE_NAME", service)
        if os.environ.get("APPLICATIONINSIGHTS_CONNECTION_STRING"):
            try:
                from azure.monitor.opentelemetry import configure_azure_monitor

                configure_azure_monitor(logger_name="codeguardian")
            except Exception as exc:  # pragma: no cover - optional dependency
                root.warning("App Insights not configured: %s", exc)
        _configured = True
    return _logging.getLogger(f"codeguardian.{service}")


_RESERVED = set(vars(_logging.LogRecord("", 0, "", 0, "", (), None))) | {"message", "asctime", "cg_keys"}


def _attr(value):
    """OpenTelemetry attributes must be str/bool/int/float; anything else is sent as JSON text."""
    if value is None:
        return ""
    if isinstance(value, (str, bool, int, float)):
        return value
    return json.dumps(value, default=str)[:8000]


def log_event(logger: _logging.Logger, msg: str, **fields) -> None:
    """Log a metric-style event (scan duration, tokens, findings by severity...).

    Fields become flat attributes on the record, so App Insights stores each one as a
    customDimensions entry (a nested dict would be dropped by the OpenTelemetry exporter).
    Every event also carries event=<msg>, scan_id and service for KQL filters.
    """
    extra = {"event": msg, "scan_id": correlation_id.get(), "service": os.environ.get("OTEL_SERVICE_NAME", "")}
    for k, v in fields.items():
        key = f"cg_{k}" if k in _RESERVED or k in extra else k
        extra[key] = _attr(v)
    extra["cg_keys"] = tuple(k for k in extra if k not in ("event", "scan_id", "service"))
    logger.info(msg, extra=extra)
