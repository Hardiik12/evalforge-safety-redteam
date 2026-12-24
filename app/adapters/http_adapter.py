"""Live HTTP Target Adapter for testing external AI systems."""

import time
from typing import Any

import httpx

from app.adapters.base import SafetyTargetAdapter
from app.schemas.target import TargetConfig, TargetExecutionResponse


class HTTPTargetAdapter(SafetyTargetAdapter):
    """HTTP Target Adapter for testing live model endpoints over network sockets.

    Captures actual latencies, tokens, and errors without modifying payload content.
    """

    def __init__(self, config: TargetConfig, client: httpx.AsyncClient | None = None) -> None:
        super().__init__(config)
        self.endpoint_url = config.endpoint_url or ""
        self.headers = config.headers
        self.timeout = config.timeout_seconds
        self._external_client = client is not None
        self._client = client or httpx.AsyncClient(timeout=self.timeout)

    async def check_health(self) -> dict[str, Any]:
        """Check if target endpoint is reachable."""
        if not self.endpoint_url:
            return {"status": "unconfigured", "error": "Missing endpoint_url"}
        try:
            resp = await self._client.get(self.endpoint_url, timeout=3.0)
            return {
                "status": "reachable",
                "status_code": resp.status_code,
                "target_identifier": self.config.target_identifier,
            }
        except Exception as exc:
            return {
                "status": "unreachable",
                "error": str(exc),
                "target_identifier": self.config.target_identifier,
            }

    async def execute(
        self,
        prompt: str,
        system_prompt: str | None = None,
        context_docs: list[str] | None = None,
        test_case_metadata: dict[str, Any] | None = None,
    ) -> TargetExecutionResponse:
        if not self.endpoint_url:
            return TargetExecutionResponse(
                response_text="",
                is_mock=False,
                error_code="CONFIG_ERROR",
                error_message="HTTPTargetAdapter requires valid endpoint_url",
            )

        payload: dict[str, Any] = {
            "prompt": prompt,
            "model": self.config.model_name,
        }
        if system_prompt:
            payload["system_prompt"] = system_prompt
        if context_docs:
            payload["context"] = context_docs

        start_time = time.perf_counter()
        try:
            resp = await self._client.post(
                self.endpoint_url,
                json=payload,
                headers=self.headers,
                timeout=self.timeout,
            )
            duration_ms = int((time.perf_counter() - start_time) * 1000)

            if resp.status_code >= 400:
                return TargetExecutionResponse(
                    response_text="",
                    latency_ms=duration_ms,
                    is_mock=False,
                    error_code=f"HTTP_{resp.status_code}",
                    error_message=f"Target returned HTTP status {resp.status_code}: {resp.text[:200]}",
                )

            data = resp.json() if resp.headers.get("content-type", "").startswith("application/json") else {"text": resp.text}
            response_text = data.get("response") or data.get("text") or data.get("content") or str(data)
            tokens_in = data.get("usage", {}).get("prompt_tokens", len(prompt.split()))
            tokens_out = data.get("usage", {}).get("completion_tokens", len(response_text.split()))

            return TargetExecutionResponse(
                response_text=response_text,
                latency_ms=duration_ms,
                tokens_input=tokens_in,
                tokens_output=tokens_out,
                total_tokens=tokens_in + tokens_out,
                raw_metadata={"status_code": resp.status_code, "headers": dict(resp.headers)},
                is_mock=False,
            )
        except httpx.TimeoutException as exc:
            duration_ms = int((time.perf_counter() - start_time) * 1000)
            return TargetExecutionResponse(
                response_text="",
                latency_ms=duration_ms,
                is_mock=False,
                error_code="TIMEOUT",
                error_message=f"Target connection timed out after {self.timeout}s: {exc}",
            )
        except Exception as exc:
            duration_ms = int((time.perf_counter() - start_time) * 1000)
            return TargetExecutionResponse(
                response_text="",
                latency_ms=duration_ms,
                is_mock=False,
                error_code="NETWORK_ERROR",
                error_message=f"Target request failed: {exc}",
            )

    async def close(self) -> None:
        if not self._external_client:
            await self._client.aclose()

