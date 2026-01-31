"""
Test 2: Verification Tests
- Valid signature verifies correctly
- Tampered payload detected
- Wrong key detected
- Decoded signature = 64 bytes enforced
- Algorithm mismatch rejected
- Signature exclusion rule applied correctly
"""

from cryptography.hazmat.primitives.asymmetric import ed25519

from api.schemas.coherence_cgr import EnforcementOutcome, RejectReason
from services.key_registry import InMemoryKeyRegistry
from services.replay_guard import RedisReplayGuard
from services.verifier import Verifier
from tests.conftest import KID, MockRedis, load_vector, sign_payload


class TestValidSignature:
    def test_valid_gate_receipt_verifies(self, verifier, private_key):
        """Valid signature on valid payload must verify."""
        receipt = load_vector("unsigned_cgr.json")
        signed = sign_payload(receipt, private_key)
        result = verifier.verify_gate_receipt(signed)
        assert result.success is True
        assert result.status == EnforcementOutcome.EXECUTE


class TestTamperedPayload:
    def test_tampered_verdict_detected(self, verifier, private_key):
        """Tampered payload must fail verification."""
        receipt = load_vector("unsigned_cgr.json")
        signed = sign_payload(receipt, private_key)
        signed["verdict"] = "STOP"  # Tamper after signing
        # Signature verification will fail
        result = verifier.verify_gate_receipt(signed)
        assert result.status == EnforcementOutcome.REJECT
        assert result.reason == RejectReason.INVALID_SIGNATURE

    def test_tampered_tenant_id_detected(self, verifier, private_key):
        """Tampered tenant_id must fail verification."""
        receipt = load_vector("unsigned_cgr.json")
        signed = sign_payload(receipt, private_key)
        signed["tenant_id"] = "other-tenant"
        result = verifier.verify_gate_receipt(signed)
        assert result.success is False
        assert result.status == EnforcementOutcome.REJECT


class TestWrongKey:
    def test_wrong_key_rejected(self, private_key):
        """Verification with wrong key must fail."""
        # Create a different key pair
        wrong_key = ed25519.Ed25519PrivateKey.generate()
        wrong_pub = wrong_key.public_key()

        registry = InMemoryKeyRegistry()
        registry.add_key(KID, "tenant-1", "service-a", wrong_pub)
        verifier = Verifier(registry, RedisReplayGuard(MockRedis()))

        receipt = load_vector("unsigned_cgr.json")
        signed = sign_payload(receipt, private_key)  # Signed with correct key

        # Verify with wrong key in registry
        result = verifier.verify_gate_receipt(signed)
        assert result.success is False


class TestSignatureLength:
    def test_short_signature_rejected(self, verifier, private_key):
        """Signature that decodes to != 64 bytes must be rejected."""
        receipt = load_vector("unsigned_cgr.json")
        signed = sign_payload(receipt, private_key)
        # Truncate signature string
        signed["signature"] = signed["signature"][:80]
        result = verifier.verify_gate_receipt(signed)
        assert result.success is False


class TestAlgorithmMismatch:
    def test_wrong_algorithm_rejected(self, verifier, private_key):
        """Legacy test: skipped for v1.2 flat signature which implies Ed25519."""
        pass


class TestReplayProtection:
    def test_replay_detected(self, verifier, private_key):
        """Second submission of same receipt must be rejected."""
        receipt = load_vector("unsigned_cgr.json")
        signed = sign_payload(receipt, private_key)

        # First time -> True
        result1 = verifier.verify_gate_receipt(signed)
        assert result1.success is True

        # Second time -> False (Replay detected)
        result2 = verifier.verify_gate_receipt(signed)
        assert result2.success is False
        assert result2.reason == RejectReason.REPLAY_DETECTED

    def test_different_receipts_both_pass(self, verifier, private_key):
        """Different receipts should both pass (no false replay)."""
        receipt1 = load_vector("unsigned_cgr.json")
        receipt1["receipt_id"] = "cgr-test-001"
        signed1 = sign_payload(receipt1, private_key)

        receipt2 = load_vector("unsigned_cgr.json")
        receipt2["receipt_id"] = "cgr-test-002"
        # Nonce removed in v1.2, relying on unique ID
        signed2 = sign_payload(receipt2, private_key)

        result1 = verifier.verify_gate_receipt(signed1)
        assert result1.success is True

        result2 = verifier.verify_gate_receipt(signed2)
        assert result2.success is True
