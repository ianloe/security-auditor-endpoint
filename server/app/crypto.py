import base64
import json
from datetime import datetime, timedelta, timezone
from uuid import UUID

import zstandard as zstd
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

MAX_COMPRESSED_BYTES = 5 * 1024 * 1024
MAX_DECOMPRESSED_BYTES = 16 * 1024 * 1024


class InternalCA:
    """Internal CA for signing agent mTLS client certificates and verifying/signing payloads."""

    def __init__(self) -> None:
        self.ca_key = ec.generate_private_key(ec.SECP256R1())
        now = datetime.now(timezone.utc)
        subject = issuer = x509.Name(
            [x509.NameAttribute(NameOID.COMMON_NAME, "Internal Security Auditor CA")]
        )
        self.ca_cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(self.ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .sign(self.ca_key, hashes.SHA256())
        )
        self.config_signing_key = ed25519.Ed25519PrivateKey.generate()
        self.config_verifying_key = self.config_signing_key.public_key()

    @property
    def ca_cert_pem(self) -> str:
        return self.ca_cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")

    @property
    def config_pubkey_b64(self) -> str:
        raw = self.config_verifying_key.public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        return base64.b64encode(raw).decode("ascii")

    def sign_csr(self, csr_pem: str, agent_id: UUID, ttl_days: int = 90) -> tuple[str, int]:
        csr = x509.load_pem_x509_csr(csr_pem.encode("utf-8"))
        if not csr.is_signature_valid:
            raise ValueError("Invalid CSR signature")
        now = datetime.now(timezone.utc)
        serial = x509.random_serial_number()
        cert = (
            x509.CertificateBuilder()
            .subject_name(
                x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, str(agent_id))])
            )
            .issuer_name(self.ca_cert.subject)
            .public_key(csr.public_key())
            .serial_number(serial)
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=ttl_days))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),
                critical=False,
            )
            .sign(self.ca_key, hashes.SHA256())
        )
        return cert.public_bytes(serialization.Encoding.PEM).decode("utf-8"), serial

    def sign_canonical_json(self, data: dict) -> str:
        canonical = json.dumps(data, separators=(",", ":"), sort_keys=False).encode("utf-8")
        sig = self.config_signing_key.sign(canonical)
        return base64.b64encode(sig).decode("ascii")


def verify_ed25519_json(raw_payload_bytes: bytes, signature_b64: str, pubkey_b64: str) -> bool:
    try:
        pub_raw = base64.b64decode(pubkey_b64)
        sig_raw = base64.b64decode(signature_b64)
        vk = ed25519.Ed25519PublicKey.from_public_bytes(pub_raw)
        vk.verify(sig_raw, raw_payload_bytes)
        return True
    except Exception:
        return False


def decompress_zstd_bounded(data: bytes, max_bytes: int = MAX_DECOMPRESSED_BYTES) -> bytes:
    if len(data) > MAX_COMPRESSED_BYTES:
        raise ValueError("Compressed payload exceeds maximum size")
    dctx = zstd.ZstdDecompressor()
    out = dctx.decompress(data, max_output_size=max_bytes)
    return out
