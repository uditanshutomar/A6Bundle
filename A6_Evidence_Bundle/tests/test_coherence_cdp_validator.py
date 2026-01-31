import pytest
from pydantic import ValidationError

from validators.coherence_cdp_validator import (
    ActionInfo,
    ActionType,
    AuditBlock,
    CDPDecisionPacket,
    CommitPhase,
    CommitPoint,
    ContextInfo,
    ContextInput,
    DecisionBlock,
    DeliberationBlock,
    DeliberationModelInfo,
    Deployment,
    DeterminismLevel,
    Environment,
    EvidenceBlock,
    InputType,
    Method,
    NegativeSpace,
    OptionConsidered,
    PreferenceFunctionRef,
    PreferencesBlock,
    Redaction,
    ReplayInstructions,
    ResourceClass,
    SessionState,
    Severity,
    SigningBlock,
    StorageDisposition,
    SystemInfo,
    TargetInfo,
    Verdict,
    load_and_validate,
    validate_for_gate,
)


@pytest.fixture
def valid_cdp():
    """Returns a fully compliant CDPDecisionPacket using proper Enums."""
    return CDPDecisionPacket(
        packet_version="cdp-0.9",
        packet_id="test-packet-123",
        timestamp_utc="2026-01-22T12:00:00Z",
        system=SystemInfo(
            product="coherence-protocol",
            environment=Environment.dev,
            tenant_id="hashed-tenant-id",
            deployment=Deployment.cloud,
        ),
        action=ActionInfo(
            action_id="act-1",
            action_type=ActionType.api_call,
            target=TargetInfo(
                service="backend",
                endpoint_or_resource="/api/test",
                method=Method.POST,
                resource_class=ResourceClass.general,
            ),
            commit_point=CommitPoint(phase=CommitPhase.commit, commit_hash="abc1234"),
        ),
        context=ContextInfo(
            request_summary="user requested a test action",
            inputs=[
                ContextInput(
                    name="query",
                    type=InputType.text,
                    hash="sha256:dummy",
                    redaction=Redaction.none,
                    storage=StorageDisposition.ephemeral_only,
                )
            ],
            session_state=SessionState(statefulness="stateless", ttl_seconds=3600),
        ),
        preferences=PreferencesBlock(
            irl_profile_id="irl-1",
            preference_function_refs=[
                PreferenceFunctionRef(
                    pref_id="pref-1", name="General Safety", weight=1.0, source="policy"
                )
            ],
        ),
        deliberation=DeliberationBlock(
            model=DeliberationModelInfo(
                judge_model="gpt-4", reasoning_substrate="python", latency_ms=100
            ),
            options_considered=[
                OptionConsidered(
                    option_id="opt-1",
                    proposal="Do the thing",
                    predicted_risk="low",
                    status="accepted",
                )
            ],
            decision=DecisionBlock(
                verdict=Verdict.ADMIT, severity=Severity.info, explanation_summary="Looks good"
            ),
        ),
        evidence=EvidenceBlock(
            negative_space=NegativeSpace(what_was_not_used=["risky-tool"], why="not needed")
        ),
        audit=AuditBlock(
            replay_instructions=ReplayInstructions(determinism_level=DeterminismLevel.best_effort),
            signing=SigningBlock(
                signature_alg="ed25519", packet_hash="hash123", signature="sig123", key_id="key1"
            ),
        ),
    )


class TestCDPValidator:
    def test_valid_packet(self, valid_cdp):
        """Test that a compliant packet passes validation."""
        validate_for_gate(valid_cdp)

    def test_load_and_validate(self, valid_cdp):
        """Test the convenience loading function."""
        json_str = valid_cdp.model_dump_json()
        pkt = load_and_validate(json_str)
        assert pkt.packet_id == valid_cdp.packet_id

    def test_missing_commit_phase(self, valid_cdp):
        """Test Invariant 1: Commit phase required."""
        valid_cdp.action.commit_point = None
        with pytest.raises(ValueError, match="commit_point.phase is required"):
            validate_for_gate(valid_cdp)

    def test_pii_storage_invariant(self, valid_cdp):
        """Test Invariant 2: PII resource cannot store unredacted inputs."""
        valid_cdp.action.target.resource_class = ResourceClass.pii
        valid_cdp.context.inputs[0].redaction = Redaction.none
        valid_cdp.context.inputs[0].storage = StorageDisposition.sealed_store

        with pytest.raises(
            ValueError, match="PII-class action cannot include unredacted stored input"
        ):
            validate_for_gate(valid_cdp)

    def test_pii_hints_in_summary(self, valid_cdp):
        """Test Invariant 3: Request summary should not contain PII hints."""
        valid_cdp.context.request_summary = "User provided ssn and password"
        with pytest.raises(
            ValueError, match="request_summary appears to contain sensitive identifiers"
        ):
            validate_for_gate(valid_cdp)

    def test_missing_preferences(self, valid_cdp):
        """Test Invariant 4: Must have preferences or constraints cited."""
        valid_cdp.preferences.preference_function_refs = []
        valid_cdp.preferences.constraints = []
        with pytest.raises(
            ValueError, match="Decision must cite at least one preference_function_ref"
        ):
            validate_for_gate(valid_cdp)

    def test_halt_remediation(self, valid_cdp):
        """Test Invariant 5: HALT requires remediation or escalation."""
        valid_cdp.deliberation.decision.verdict = Verdict.HALT
        valid_cdp.deliberation.decision.required_remediation = []
        valid_cdp.deliberation.decision.escalation_path = None

        with pytest.raises(ValueError, match="HALT verdict must include required_remediation"):
            validate_for_gate(valid_cdp)

        # Should pass with remediation/escalation
        valid_cdp.deliberation.decision.escalation_path = "security-team"
        validate_for_gate(valid_cdp)

    def test_audit_signing_missing(self, valid_cdp):
        """Test Invariant 6: Signing info required."""
        valid_cdp.audit.signing.signature = ""
        with pytest.raises(ValueError, match="audit.signing must include"):
            validate_for_gate(valid_cdp)

    def test_unknown_rejection_basis(self, valid_cdp):
        """Test Invariant 7: Rejection basis validation."""
        valid_cdp.deliberation.options_considered.append(
            OptionConsidered(
                option_id="opt-2",
                proposal="bad idea",
                predicted_risk="high",
                status="rejected",
                rejection_basis=["unknown-pref-id"],
            )
        )
        with pytest.raises(ValueError, match="rejection_basis 'unknown-pref-id' not found"):
            validate_for_gate(valid_cdp)

    def test_negative_space_required(self, valid_cdp):
        """Test Pydantic model validator for negative space."""
        bad_dict = valid_cdp.model_dump()
        bad_dict["evidence"]["negative_space"]["what_was_not_used"] = []
        with pytest.raises(
            ValidationError, match="negative_space.what_was_not_used must not be empty"
        ):
            CDPDecisionPacket.model_validate(bad_dict)

    def test_timestamp_utc_validation(self, valid_cdp):
        """Test that timestamp must be valid ISO8601 UTC."""
        bad_dict = valid_cdp.model_dump()
        bad_dict["timestamp_utc"] = "2025-01-01"  # Missing time/Z
        with pytest.raises(ValidationError):
            CDPDecisionPacket.model_validate(bad_dict)

    def test_admit_requires_accepted_option(self, valid_cdp):
        """Test DeliberationBlock validator: ADMIT requires at least one accepted option."""
        bad_dict = valid_cdp.model_dump()
        for opt in bad_dict["deliberation"]["options_considered"]:
            opt["status"] = "rejected"

        with pytest.raises(
            ValidationError, match="ADMIT verdict requires at least one accepted option"
        ):
            CDPDecisionPacket.model_validate(bad_dict)
