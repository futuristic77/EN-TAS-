from __future__ import annotations

import json
import os
import shutil
from dataclasses import asdict, dataclass
from pathlib import Path


@dataclass
class AgentConfig:
    api_url: str = "http://localhost:8000/api/v1"
    explicit_consent_granted: bool = False
    permission_mode: str = "diagnostic_only"
    max_cpu_percent: int = 50
    max_ram_percent: int = 50
    max_gpu_percent: int = 50
    device_id: str | None = None
    agent_token: str | None = None


class ConfigManager:
    def __init__(self, config_dir: Path | None = None) -> None:
        default_dir = Path(os.getenv("ENTAS_AGENT_CONFIG_DIR", "~/.entas")).expanduser()
        self.config_dir = config_dir or default_dir
        self.config_file = self.config_dir / "agent_config.json"
        self.trust_store_file = self.config_dir / "trust_store.json"
        self.replay_cache_file = self.config_dir / "replay_cache.json"

    def load(self) -> AgentConfig:
        if not self.config_file.exists():
            return AgentConfig()
        try:
            raw = json.loads(self.config_file.read_text(encoding="utf-8"))
            return AgentConfig(
                api_url=str(raw.get("api_url", "http://localhost:8000/api/v1")),
                explicit_consent_granted=bool(raw.get("explicit_consent_granted", False)),
                permission_mode=str(raw.get("permission_mode", "diagnostic_only")),
                max_cpu_percent=int(raw.get("max_cpu_percent", 50)),
                max_ram_percent=int(raw.get("max_ram_percent", 50)),
                max_gpu_percent=int(raw.get("max_gpu_percent", 50)),
                device_id=raw.get("device_id"),
                agent_token=raw.get("agent_token"),
            )
        except (OSError, ValueError, TypeError):
            return AgentConfig()

    def save(self, config: AgentConfig) -> None:
        self.config_dir.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(asdict(config), indent=2)
        self.config_file.write_text(payload, encoding="utf-8")
        if os.name == "posix":
            os.chmod(self.config_file, 0o600)

    def uninstall_clean(self) -> bool:
        if self.config_dir.exists():
            shutil.rmtree(self.config_dir)
            return True
        return False
