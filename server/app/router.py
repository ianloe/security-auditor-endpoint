import hashlib
import json
import secrets
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status

from app.crypto import (
    MAX_COMPRESSED_BYTES,
    MAX_DECOMPRESSED_BYTES,
    InternalCA,
    decompress_zstd_bounded,
    verify_ed25519_json,
)
from app.defectdojo_adapter import to_defectdojo_generic_findings
from app.schemas import (
    AgentHealthView,
    CheckStatus,
    EnrolRequest,
    EnrolResponse,
    PolicyConfigPayload,
    RotateRequest,
    RotateResponse,
    SignedPolicyConfig,
    SignedReport,
    TokenCreateRequest,
    TokenCreateResponse,
)

DEFAULT_ENABLED_CHECKS = [
    "host.info",
    "software.inventory",
    "updates.pending",
    "disk_encryption.status",
    "endpoint_security.status",
    "identity_policy.status",
    "network_services.status",
    "remote_access.status",
]


@dataclass
class AgentRecord:
    agent_id: UUID
    hostname: str
    os_family: str
    arch: str
    agent_pubkey_b64: str
    cert_serial: int
    revoked: bool = False
    last_sequence: int = 0
    agent_version: str | None = None
    last_seen: datetime | None = None
    last_checks_passed: int = 0
    last_checks_failed: int = 0
    last_checks_unknown: int = 0
    open_findings: dict[str, dict] = field(default_factory=dict)


class EndpointRegistry:
    """In-memory state store (mirrors SQLAlchemy models for Phase 1 standalone & integration tests)."""

    def __init__(self, stale_after_secs: int = 7200, rate_limit_per_min: int = 30) -> None:
        self.ca = InternalCA()
        self.stale_after_secs = stale_after_secs
        self.rate_limit_per_min = rate_limit_per_min
        self.tokens: dict[str, datetime] = {}  # sha256(token) -> expires_at
        self.agents: dict[UUID, AgentRecord] = {}
        self.rate_windows: dict[UUID, deque[float]] = defaultdict(deque)
        self.config_version = 1

    def create_token(self, ttl_seconds: int) -> TokenCreateResponse:
        raw = secrets.token_urlsafe(32)
        digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        expires_at = datetime.now(timezone.utc) + timedelta(seconds=ttl_seconds)
        self.tokens[digest] = expires_at
        return TokenCreateResponse(token=raw, expires_at=expires_at)

    def consume_token(self, raw_token: str) -> bool:
        digest = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        expires_at = self.tokens.pop(digest, None)
        if expires_at is None:
            return False
        return datetime.now(timezone.utc) <= expires_at

    def build_signed_config(self) -> SignedPolicyConfig:
        payload = PolicyConfigPayload(
            schema_version="1.0",
            config_version=self.config_version,
            poll_interval_secs=300,
            scan_interval_secs=3600,
            enabled_checks=DEFAULT_ENABLED_CHECKS,
            pause_on_battery=True,
        )
        sig = self.ca.sign_canonical_json(payload.model_dump())
        return SignedPolicyConfig(payload=payload, signature=sig)

    def check_rate_limit(self, agent_id: UUID) -> bool:
        now = time.monotonic()
        win = self.rate_windows[agent_id]
        while win and now - win[0] > 60.0:
            win.popleft()
        if len(win) >= self.rate_limit_per_min:
            return False
        win.append(now)
        return True


_default_registry = EndpointRegistry()


def get_registry() -> EndpointRegistry:
    return _default_registry


def require_authenticated_agent(
    x_client_cert_cn: str | None = Header(default=None),
    registry: EndpointRegistry = Depends(get_registry),
) -> AgentRecord:
    if not x_client_cert_cn:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing mTLS client certificate identity",
        )
    try:
        agent_id = UUID(x_client_cert_cn)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid client certificate CN",
        ) from exc

    agent = registry.agents.get(agent_id)
    if not agent or agent.revoked:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Agent unknown or revoked",
        )
    return agent


router = APIRouter(prefix="/api/v1/agents", tags=["endpoint-agents"])


@router.post("/tokens", response_model=TokenCreateResponse)
async def issue_enrolment_token(
    req: TokenCreateRequest,
    registry: EndpointRegistry = Depends(get_registry),
) -> TokenCreateResponse:
    return registry.create_token(req.ttl_seconds)


@router.post("/enrol", response_model=EnrolResponse)
async def enrol_agent(
    req: EnrolRequest,
    registry: EndpointRegistry = Depends(get_registry),
) -> EnrolResponse:
    if not registry.consume_token(req.token):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired enrolment token",
        )
    agent_id = uuid4()
    try:
        client_cert_pem, serial = registry.ca.sign_csr(req.csr_pem, agent_id)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    registry.agents[agent_id] = AgentRecord(
        agent_id=agent_id,
        hostname=req.hostname,
        os_family=req.os_family,
        arch=req.arch,
        agent_pubkey_b64=req.agent_pubkey_b64,
        cert_serial=serial,
    )
    return EnrolResponse(
        agent_id=agent_id,
        client_cert_pem=client_cert_pem,
        ca_cert_pem=registry.ca.ca_cert_pem,
        config_pubkey_b64=registry.ca.config_pubkey_b64,
        initial_config=registry.build_signed_config(),
    )


@router.post("/{agent_id}/revoke")
async def revoke_agent(
    agent_id: UUID,
    registry: EndpointRegistry = Depends(get_registry),
) -> dict:
    agent = registry.agents.get(agent_id)
    if not agent:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found")
    agent.revoked = True
    return {"agent_id": str(agent_id), "revoked": True}


@router.post("/rotate", response_model=RotateResponse)
async def rotate_certificate(
    req: RotateRequest,
    agent: AgentRecord = Depends(require_authenticated_agent),
    registry: EndpointRegistry = Depends(get_registry),
) -> RotateResponse:
    try:
        cert_pem, serial = registry.ca.sign_csr(req.csr_pem, agent.agent_id)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    agent.cert_serial = serial
    agent.agent_pubkey_b64 = req.new_agent_pubkey_b64
    return RotateResponse(client_cert_pem=cert_pem)


@router.get("/config", response_model=SignedPolicyConfig)
async def get_signed_config(
    _agent: AgentRecord = Depends(require_authenticated_agent),
    registry: EndpointRegistry = Depends(get_registry),
) -> SignedPolicyConfig:
    return registry.build_signed_config()


@router.post("/ingest")
async def ingest_report(
    request: Request,
    agent: AgentRecord = Depends(require_authenticated_agent),
    registry: EndpointRegistry = Depends(get_registry),
) -> dict:
    if not registry.check_rate_limit(agent.agent_id):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded",
        )

    raw_body = await request.body()
    if len(raw_body) > MAX_COMPRESSED_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail="Payload exceeds compressed size limit",
        )

    encoding = request.headers.get("content-encoding", "").lower()
    if encoding == "zstd":
        try:
            raw_json = decompress_zstd_bounded(raw_body, MAX_DECOMPRESSED_BYTES)
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid zstd payload: {exc}",
            ) from exc
    else:
        raw_json = raw_body

    try:
        parsed_dict = json.loads(raw_json)
        signed = SignedReport.model_validate(parsed_dict)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid report schema: {exc}",
        ) from exc

    if signed.payload.agent_id != agent.agent_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Report agent_id does not match client certificate",
        )

    canonical_payload = json.dumps(
        parsed_dict["payload"], separators=(",", ":"), sort_keys=False
    ).encode("utf-8")
    if not verify_ed25519_json(canonical_payload, signed.signature, agent.agent_pubkey_b64):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid report signature",
        )

    if signed.payload.sequence <= agent.last_sequence:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Stale or replayed report sequence",
        )

    agent.last_sequence = signed.payload.sequence
    agent.agent_version = signed.payload.agent_version
    agent.last_seen = datetime.now(timezone.utc)
    agent.last_checks_passed = sum(
        1 for c in signed.payload.checks if c.status == CheckStatus.PASS
    )
    agent.last_checks_failed = sum(
        1 for c in signed.payload.checks if c.status == CheckStatus.FAIL
    )
    agent.last_checks_unknown = sum(
        1 for c in signed.payload.checks if c.status == CheckStatus.UNKNOWN
    )

    dd_payload = to_defectdojo_generic_findings(signed.payload)
    for finding in dd_payload["findings"]:
        agent.open_findings[finding["unique_id_from_tool"]] = finding

    return {
        "accepted": True,
        "report_id": str(signed.payload.report_id),
        "defectdojo_findings_prepared": len(dd_payload["findings"]),
    }


@router.get("/dashboard/health", response_model=list[AgentHealthView])
async def dashboard_agent_health(
    registry: EndpointRegistry = Depends(get_registry),
) -> list[AgentHealthView]:
    now = datetime.now(timezone.utc)
    out: list[AgentHealthView] = []
    for agent in registry.agents.values():
        if agent.revoked:
            agent_status = "revoked"
        elif agent.last_seen is None or (now - agent.last_seen).total_seconds() > registry.stale_after_secs:
            agent_status = "stale"
        else:
            agent_status = "active"
        out.append(
            AgentHealthView(
                agent_id=agent.agent_id,
                hostname=agent.hostname,
                os_family=agent.os_family,
                arch=agent.arch,
                agent_version=agent.agent_version,
                status=agent_status,
                last_seen=agent.last_seen,
                checks_passed=agent.last_checks_passed,
                checks_failed=agent.last_checks_failed,
                checks_unknown=agent.last_checks_unknown,
            )
        )
    return out
