from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


def validate_api_url(api_url: str) -> str:
    parsed = urllib.parse.urlparse(api_url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("API URL must use http or https.")
    is_local = parsed.hostname in ("localhost", "127.0.0.1", "::1")
    if parsed.scheme == "http" and not is_local:
        raise ValueError("Plaintext HTTP is only allowed for localhost; remote endpoints require HTTPS.")
    return api_url.rstrip("/")


class AgentNetworkClient:
    def __init__(self, api_url: str, timeout_seconds: float = 10.0) -> None:
        self.base_url = validate_api_url(api_url)
        self.timeout_seconds = timeout_seconds

    def _post_json(self, path: str, payload: dict[str, Any], token: str | None = None) -> dict[str, Any]:
        body = json.dumps(payload).encode("utf-8")
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(
            url=f"{self.base_url}{path}",
            data=body,
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="ignore")
            raise RuntimeError(f"HTTP {exc.code} from {path}: {detail}") from exc

    def _get_json(self, path: str, token: str) -> dict[str, Any]:
        headers = {"Accept": "application/json", "Authorization": f"Bearer {token}"}
        req = urllib.request.Request(url=f"{self.base_url}{path}", headers=headers, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="ignore")
            raise RuntimeError(f"HTTP {exc.code} from {path}: {detail}") from exc

    def register_device(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._post_json("/devices/register", payload)

    def send_heartbeat(self, payload: dict[str, Any], token: str) -> dict[str, Any]:
        return self._post_json("/agents/heartbeat", payload, token=token)

    def get_trust_keys(self, device_id: str, token: str) -> dict[str, Any]:
        query = urllib.parse.urlencode({"device_id": device_id})
        return self._get_json(f"/agents/trust-keys?{query}", token=token)

    def submit_benchmark(self, payload: dict[str, Any], token: str) -> dict[str, Any]:
        return self._post_json("/agents/benchmarks", payload, token=token)
