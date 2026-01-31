import re

import pytest
from pydantic import ValidationError

from api.schemas.coherence_cgr import DIGEST_PATTERN, GateReceipt


def test_digest_pattern_strictness():
    """
    Validate that the DIGEST_PATTERN checks for 'sha256:' prefix and 64 hex chars.
    """
    pattern = re.compile(DIGEST_PATTERN)

    # Valid
    assert pattern.match("sha256:" + "a" * 64)
    assert pattern.match("sha256:" + "0123456789abcdef" * 4)

    # Invalid: Wrong prefix
    assert not pattern.match("sha512:" + "a" * 64)
    assert not pattern.match("md5:" + "a" * 32)
    assert not pattern.match("a" * 64)

    # Invalid: Wrong length
    assert not pattern.match("sha256:" + "a" * 63)
    assert not pattern.match("sha256:" + "a" * 65)

    # Invalid: Non-hex
    assert not pattern.match("sha256:" + "z" * 64)


def test_gate_receipt_digest_validation():
    """
    Test GateReceipt model validation for digests.
    """
    valid_receipt = {
        "receipt_type": "GateReceipt",
        "version": "1.2",
        "receipt_id": "test_id",
        "aud": "test_aud",
        "tenant_id": "test_tenant",
        "subject": {"action_id": "act_1", "action_digest": "sha256:" + "a" * 64},
        "policy": {"policy_digest": "sha256:" + "b" * 64, "epoch": 1, "version": "1.0"},
        "issued_at": "2024-01-01T12:00:00.000Z",
        "expires_at": "2024-01-01T12:05:00.000Z",
        "signature": "A" * 86,
        "signer_pubkey": "B" * 43,
    }

    # Should pass
    GateReceipt.model_validate(valid_receipt)

    # Invalid action_digest
    invalid_receipt = valid_receipt.copy()
    invalid_receipt["subject"] = {"action_id": "act_1", "action_digest": "bad_digest"}
    with pytest.raises(ValidationError):
        GateReceipt.model_validate(invalid_receipt)

    # Invalid policy_digest
    invalid_receipt = valid_receipt.copy()
    invalid_receipt["policy"] = {"policy_id": "pol_1", "policy_digest": "sha256:short"}
    with pytest.raises(ValidationError):
        GateReceipt.model_validate(invalid_receipt)
