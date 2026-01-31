import re

import pytest
from pydantic import ValidationError

from api.schemas.coherence_cgr import TIMESTAMP_PATTERN, GateReceipt


def test_timestamp_pattern_strictness():
    """
    Validate that the TIMESTAMP_PATTERN requires milliseconds and 'Z'.
    """
    pattern = re.compile(TIMESTAMP_PATTERN)

    # Valid (Must have 3 digit ms)
    assert pattern.match("2024-01-01T12:00:00.123Z")
    assert pattern.match("2024-01-01T12:00:00.000Z")

    # Invalid: No Milliseconds
    assert not pattern.match("2024-01-01T12:00:00Z")

    # Invalid: No Z
    assert not pattern.match("2024-01-01T12:00:00.000")

    # Invalid: Offset
    assert not pattern.match("2024-01-01T12:00:00.000+00:00")


def test_gate_receipt_timestamp_validation():
    """
    Test GateReceipt model validation for timestamps.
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

    # Invalid issued_at (no milliseconds)
    invalid_receipt = valid_receipt.copy()
    invalid_receipt["issued_at"] = "2024-01-01T12:00:00Z"
    with pytest.raises(ValidationError) as excinfo:
        GateReceipt.model_validate(invalid_receipt)
    assert "String should match pattern" in str(excinfo.value)

    # Invalid expires_at (no milliseconds)
    invalid_receipt = valid_receipt.copy()
    invalid_receipt["expires_at"] = "2024-01-01T12:05:00Z"
    with pytest.raises(ValidationError):
        GateReceipt.model_validate(invalid_receipt)
