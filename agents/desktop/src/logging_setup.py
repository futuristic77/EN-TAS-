from __future__ import annotations

import logging
import re


class RedactingFilter(logging.Filter):
    """Ensure bearer tokens are never written to agent log files."""

    TOKEN_PATTERN = re.compile(r"(entas_ag_[A-Za-z0-9_\-]+)")

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = self.TOKEN_PATTERN.sub("[REDACTED_AGENT_TOKEN]", record.msg)
        return True


def configure_agent_logger(level: int = logging.INFO) -> logging.Logger:
    logger = logging.getLogger("entas.agent")
    if not logger.handlers:
        handler = logging.StreamHandler()
        formatter = logging.Formatter(
            fmt="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
            datefmt="%Y-%m-%dT%H:%M:%SZ",
        )
        handler.setFormatter(formatter)
        handler.addFilter(RedactingFilter())
        logger.addHandler(handler)
    logger.setLevel(level)
    return logger
