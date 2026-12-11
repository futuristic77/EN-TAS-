from __future__ import annotations

import hashlib
import os
import platform
import socket
import uuid
from pathlib import Path


def _read_machine_id() -> str:
    for candidate in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        path = Path(candidate)
        if path.exists():
            try:
                content = path.read_text(encoding="utf-8").strip()
                if content:
                    return content
            except OSError:
                pass
    return f"{platform.node()}:{uuid.getnode()}"


def compute_device_fingerprint() -> str:
    """
    Generate a deterministic, non-reversible SHA-256 hardware/OS fingerprint.
    Avoids transmitting raw MAC addresses or local usernames.
    """
    seed = "|".join(
        [
            platform.system(),
            platform.machine(),
            socket.gethostname(),
            _read_machine_id(),
            str(os.cpu_count() or 1),
        ]
    )
    digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()
    return f"entas-fp-{digest[:32]}"
