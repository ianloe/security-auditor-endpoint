import base64
import json
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import zstandard as zstd
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

from app.main import app
from app.router import EndpointRegistry, get_registry


def make_csr_and_keys(hostname: str) -> tuple[str, ed25519.Ed25519PrivateKey, str]:
    tls_key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)]))
        .sign(tls_key, hashes.SHA256())
    )
    csr_pem = csr.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    sign_key = ed25519.Ed25519PrivateKey.generate()
    pub_raw = sign_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    pub_b64 = base64.b64encode(pub_raw).decode("ascii")
    return csr_pem, sign_key, pub_b64


def sign_report_payload(payload: dict, sign_key: ed25519.Ed25519PrivateKey) -> dict:
    canonical = json.dumps(payload, separators=(",", ":"), sort_keys=False).encode("utf-8")
    sig = base64.b64encode(sign_key.sign(canonical)).decode("ascii")
    return {"payload": payload, "signature": sig}


def test_enrolment_single_use_ingestion_and_revocation():
    registry = EndpointRegistry(stale_after_secs=60, rate_limit_per_min=5)
    app.dependency_overrides[get_registry] = lambda: registry
    client = TestClient(app)

    # 1. Issue single-use token
    tok_resp = client.post("/api/v1/agents/tokens", json={"ttl_seconds": 300})
    assert tok_resp.status_code == 200
    token = tok_resp.json()["token"]

    # 2. Enrol agent
    csr_pem, sign_key, pub_b64 = make_csr_and_keys("host-01")
    enrol_resp = client.post(
        "/api/v1/agents/enrol",
        json={
            "token": token,
            "hostname": "host-01",
            "os_family": "linux",
            "arch": "x86_64",
            "csr_pem": csr_pem,
            "agent_pubkey_b64": pub_b64,
        },
    )
    assert enrol_resp.status_code == 200
    data = enrol_resp.json()
    agent_id = data["agent_id"]
    assert "BEGIN CERTIFICATE" in data["client_cert_pem"]

    # 3. Replay of single-use token must fail
    replay = client.post(
        "/api/v1/agents/enrol",
        json={
            "token": token,
            "hostname": "host-02",
            "os_family": "linux",
            "arch": "x86_64",
            "csr_pem": csr_pem,
            "agent_pubkey_b64": pub_b64,
        },
    )
    assert replay.status_code == 401

    # 4. Submit zstd-compressed signed report with Fail check
    report_payload = {
        "schema_version": "1.0",
        "report_id": str(uuid4()),
        "agent_id": agent_id,
        "agent_version": "0.1.0",
        "sequence": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "host": {
            "hostname": "host-01",
            "os_family": "linux",
            "os_name": "Ubuntu",
            "os_version": "24.04",
            "patch_level": "6.8.0",
            "arch": "x86_64",
            "uptime_secs": 1200,
            "on_battery": False,
        },
        "inventory": [],
        "checks": [
            {
                "check_id": "disk_encryption.status",
                "category": "disk_encryption",
                "status": "fail",
                "summary": "Root volume is not encrypted",
                "evidence": {"luks": False},
                "requires_elevation": True,
                "collected_at": datetime.now(timezone.utc).isoformat(),
            }
        ],
    }
    signed = sign_report_payload(report_payload, sign_key)
    compressed = zstd.ZstdCompressor().compress(json.dumps(signed).encode("utf-8"))

    ingest_resp = client.post(
        "/api/v1/agents/ingest",
        content=compressed,
        headers={
            "Content-Encoding": "zstd",
            "Content-Type": "application/json",
            "X-Client-Cert-CN": agent_id,
        },
    )
    assert ingest_resp.status_code == 200
    assert ingest_resp.json()["defectdojo_findings_prepared"] == 1

    # 5. Tampered signature rejected
    tampered = dict(signed)
    tampered["payload"] = dict(report_payload, sequence=2)
    bad_sig = client.post(
        "/api/v1/agents/ingest",
        json=tampered,
        headers={"X-Client-Cert-CN": agent_id},
    )
    assert bad_sig.status_code == 400

    # 6. Stale agent keeps findings open (never closed by silence)
    agent_rec = registry.agents[next(iter(registry.agents))]
    agent_rec.last_seen = datetime.now(timezone.utc) - timedelta(seconds=120)
    health_resp = client.get("/api/v1/agents/dashboard/health")
    assert health_resp.status_code == 200
    assert health_resp.json()[0]["status"] == "stale"
    assert len(agent_rec.open_findings) == 1

    # 7. Revoke agent -> subsequent requests rejected with 403
    rev_resp = client.post(f"/api/v1/agents/{agent_id}/revoke")
    assert rev_resp.status_code == 200
    after_rev = client.get(
        "/api/v1/agents/config",
        headers={"X-Client-Cert-CN": agent_id},
    )
    assert after_rev.status_code == 403
