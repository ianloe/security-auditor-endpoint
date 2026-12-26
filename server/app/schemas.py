from datetime import datetime
from enum import Enum
from typing import Any
from uuid import UUID

from pydantic import BaseModel, Field


class CheckStatus(str, Enum):
    PASS = "pass"
    FAIL = "fail"
    NOT_APPLICABLE = "not_applicable"
    UNKNOWN = "unknown"


class CheckCategory(str, Enum):
    HOST = "host"
    SOFTWARE = "software"
    UPDATES = "updates"
    DISK_ENCRYPTION = "disk_encryption"
    ENDPOINT_SECURITY = "endpoint_security"
    IDENTITY_POLICY = "identity_policy"
    NETWORK_SERVICES = "network_services"
    REMOTE_ACCESS = "remote_access"


class CollectorResult(BaseModel):
    check_id: str
    category: CheckCategory
    status: CheckStatus
    summary: str
    evidence: dict[str, Any] = Field(default_factory=dict)
    requires_elevation: bool
    collected_at: datetime


class HostInfo(BaseModel):
    hostname: str
    os_family: str
    os_name: str
    os_version: str
    patch_level: str
    arch: str
    uptime_secs: int
    on_battery: bool | None = None


class PackageInfo(BaseModel):
    name: str
    version: str
    source: str
    arch: str | None = None


class ReportPayload(BaseModel):
    schema_version: str
    report_id: UUID
    agent_id: UUID
    agent_version: str
    sequence: int
    generated_at: datetime
    host: HostInfo
    inventory: list[PackageInfo] = Field(default_factory=list)
    checks: list[CollectorResult] = Field(default_factory=list)


class SignedReport(BaseModel):
    payload: ReportPayload
    signature: str


class PolicyConfigPayload(BaseModel):
    schema_version: str = "1.0"
    config_version: int
    poll_interval_secs: int = Field(ge=30)
    scan_interval_secs: int = Field(ge=60)
    enabled_checks: list[str]
    pause_on_battery: bool = True


class SignedPolicyConfig(BaseModel):
    payload: PolicyConfigPayload
    signature: str


class EnrolRequest(BaseModel):
    token: str
    hostname: str
    os_family: str
    arch: str
    csr_pem: str
    agent_pubkey_b64: str


class EnrolResponse(BaseModel):
    agent_id: UUID
    client_cert_pem: str
    ca_cert_pem: str
    config_pubkey_b64: str
    initial_config: SignedPolicyConfig


class RotateRequest(BaseModel):
    csr_pem: str
    new_agent_pubkey_b64: str


class RotateResponse(BaseModel):
    client_cert_pem: str


class TokenCreateRequest(BaseModel):
    ttl_seconds: int = Field(default=900, ge=60, le=86400)


class TokenCreateResponse(BaseModel):
    token: str
    expires_at: datetime


class AgentHealthView(BaseModel):
    agent_id: UUID
    hostname: str
    os_family: str
    arch: str
    agent_version: str | None
    status: str  # active | stale | revoked
    last_seen: datetime | None
    checks_passed: int
    checks_failed: int
    checks_unknown: int
