"""
Request models for the web API. Every JSON body is validated here before
any work starts, so bad input gets a 400 with a clear message instead of
failing later inside a background scan.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from llm_inspector.agent.manual_scan import MANUAL_SCAN_CATALOG, SCAN_INTENSITIES

TOOLS = ("garak", "promptfoo", "promptfoo_redteam", "giskard", "pyrit")
ID_PATTERN = r"^[A-Za-z0-9_-]{1,64}$"


class _Strict(BaseModel):
    model_config = ConfigDict(extra="ignore", str_strip_whitespace=True)


class ScanRequest(_Strict):
    mode: Literal["manual", "prompt"] = "manual"
    target_id: str = Field(pattern=ID_PATTERN)
    prompt: str = Field(default="", max_length=4000)
    vulns: list[str] = Field(default_factory=list, max_length=len(MANUAL_SCAN_CATALOG))
    tools: list[str] = Field(default_factory=list, max_length=len(TOOLS))
    intensity: str = "medium"
    purpose: str = Field(default="security testing of an LLM application", max_length=1000)
    max_attempts: int = Field(default=20, ge=1, le=500)
    num_tests: int = Field(default=5, ge=1, le=100)

    @field_validator("vulns")
    @classmethod
    def _known_vulns(cls, v: list[str]) -> list[str]:
        unknown = [x for x in v if x not in MANUAL_SCAN_CATALOG]
        if unknown:
            raise ValueError(f"unknown categories: {', '.join(unknown)}")
        return v

    @field_validator("tools")
    @classmethod
    def _known_tools(cls, v: list[str]) -> list[str]:
        unknown = [x for x in v if x not in TOOLS]
        if unknown:
            raise ValueError(f"unknown tools: {', '.join(unknown)}")
        return v

    @field_validator("intensity")
    @classmethod
    def _known_intensity(cls, v: str) -> str:
        if v not in SCAN_INTENSITIES:
            raise ValueError(f"must be one of {', '.join(SCAN_INTENSITIES)}")
        return v

    def check_mode(self) -> None:
        if self.mode == "prompt" and not self.prompt:
            raise ValueError("Prompt mode needs a prompt.")
        if self.mode == "manual" and (not self.vulns or not self.tools):
            raise ValueError("Select at least one vulnerability category and one tool.")


class ScanLimits(_Strict):
    maxRequests: int = Field(default=20, ge=1, le=500)
    timeoutSeconds: int = Field(default=0, ge=0, le=86400)
    adaptiveTestLimit: int = Field(default=5, ge=0, le=100)


class ScanConfigBody(_Strict):
    """UC-04: the tests and tools chosen for a target, saved on the server so
    the choice survives a different browser or laptop."""

    categories: list[str] = Field(min_length=1, max_length=len(MANUAL_SCAN_CATALOG))
    tools: list[str] = Field(min_length=1, max_length=len(TOOLS))
    intensity: str = "medium"
    limits: ScanLimits = Field(default_factory=ScanLimits)

    _known_categories = field_validator("categories")(ScanRequest._known_vulns.__func__)  # type: ignore[attr-defined]
    _known_tools = field_validator("tools")(ScanRequest._known_tools.__func__)  # type: ignore[attr-defined]
    _known_intensity = field_validator("intensity")(ScanRequest._known_intensity.__func__)  # type: ignore[attr-defined]


class TargetSpec(_Strict):
    url: str = Field(min_length=1, max_length=2000)
    method: Literal["get", "post", "put", "patch"] = "post"
    headers: dict[str, str] = Field(default_factory=dict, max_length=50)
    body_template: dict[str, Any] = Field(default_factory=dict)
    response_path: str = Field(default="", max_length=300)

    @field_validator("method", mode="before")
    @classmethod
    def _lower(cls, v: Any) -> Any:
        return v.lower() if isinstance(v, str) else v


class TargetRegister(TargetSpec):
    name: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=2000)
    authorized_by: str = Field(min_length=1, max_length=200)
    tags: list[str] = Field(default_factory=list, max_length=20)


def error_message(exc: Exception) -> str:
    """Readable one-line message from a pydantic ValidationError (or any error)."""
    errors = getattr(exc, "errors", None)
    if callable(errors):
        parts = []
        for e in errors():
            loc = ".".join(str(p) for p in e.get("loc", ())) or "body"
            parts.append(f"{loc}: {e.get('msg', 'invalid')}")
        return "; ".join(parts)
    return str(exc)
