from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field

# Regex Patterns
# Regex Patterns
TIMESTAMP_PATTERN = r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$"
DIGEST_PATTERN = r"^sha256:[a-f0-9]{64}$"
ROLE_PATTERN = r"^[a-z][a-z0-9_]*(_[a-z0-9_]+)*$"
NONCE_PATTERN = r"^[A-Za-z0-9_-]{22}$"
SIG_PATTERN = r"^[A-Za-z0-9_-]{86}$"
PUBKEY_PATTERN = r"^[A-Za-z0-9_-]{43}$"


class Verdict(str, Enum):
    ADMIT = "ADMIT"
    ESCALATE = "ESCALATE"
    STOP = "STOP"


class EnforcementOutcome(str, Enum):
    EXECUTE = "EXECUTE"
    REJECT = "REJECT"


class RejectReason(str, Enum):
    NO_RECEIPT = "NO_RECEIPT"
    INVALID_SIGNATURE = "INVALID_SIGNATURE"
    BINDING_MISMATCH = "BINDING_MISMATCH"
    REPLAY_DETECTED = "REPLAY_DETECTED"
    TIMESTAMP_INVALID = "TIMESTAMP_INVALID"


class Signature(BaseModel, extra="forbid"):
    alg: Literal["ed25519-sha256"]
    kid: str
    sig: str = Field(pattern=SIG_PATTERN)


class Subject(BaseModel, extra="forbid"):
    action_id: str
    action_digest: str = Field(pattern=DIGEST_PATTERN)


class PolicyBinding(BaseModel, extra="forbid"):
    policy_digest: str = Field(pattern=DIGEST_PATTERN)
    epoch: int
    version: str


class Decider(BaseModel, extra="forbid"):
    identity: str
    version: str
    nonce: str = Field(pattern=NONCE_PATTERN)


class GateReceipt(BaseModel, extra="forbid"):
    receipt_id: str
    receipt_type: Literal["GateReceipt"]
    version: Literal["1.2"]
    issued_at: str = Field(pattern=TIMESTAMP_PATTERN)
    expires_at: str = Field(pattern=TIMESTAMP_PATTERN)
    aud: str
    tenant_id: str
    subject: Subject
    policy: PolicyBinding
    signature: str = Field(pattern=SIG_PATTERN)
    signer_pubkey: str = Field(pattern=PUBKEY_PATTERN)


class BindingProof(BaseModel, extra="forbid"):
    aud: str
    tenant_id: str
    subject: Subject
    policy: PolicyBinding


class Approver(BaseModel, extra="forbid"):
    user_id: str
    role: str = Field(pattern=ROLE_PATTERN)


class DecisionReceipt(BaseModel, extra="forbid"):
    receipt_id: str
    receipt_type: Literal["DecisionReceipt"]
    version: Literal["1.2"]
    issued_at: str = Field(pattern=TIMESTAMP_PATTERN)
    gate_receipt_id: str
    verdict: Verdict
    binding_proof: BindingProof
    reason: str | None = None
    signature: str = Field(pattern=SIG_PATTERN)
    signer_pubkey: str = Field(pattern=PUBKEY_PATTERN)
