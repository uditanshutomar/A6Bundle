import json
import os
import sys
from pathlib import Path

import pytest

try:
    from dotenv import load_dotenv

    HAS_DOTENV = True
except ImportError:
    HAS_DOTENV = False

    def load_dotenv() -> bool:  # type: ignore
        return False


from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

# 1. ---------- Project Path Configuration ----------
# Resolves to the 'backend' directory to ensure internal imports work
ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# 2. ---------- Load .env and Infrastructure Defaults ----------
if HAS_DOTENV:
    load_dotenv()

os.environ.setdefault("SME_TEST_MODE", "1")
os.environ.setdefault("OPENAI_API_KEY", "test-openai")
os.environ.setdefault("PINECONE_API_KEY", "dummy")
os.environ.setdefault("PINECONE_INDEX", "axis-memory")
os.environ.setdefault(
    "PINECONE_INDEXES",
    "axis-memory,sentinel-memory,oria-memory,test-index,signal-engine",
)
os.environ.setdefault("PINECONE_ENVIRONMENT", "us-east-1")
os.environ.setdefault("PINECONE_DIMENSION", "384")

# 3. ---------- System-wide Stubs (Legacy) ----------
from utils.pinecone_stub import install as _install_pinecone_stub  # noqa: E402

# Always install for tests to ensure deterministic vector operations
_install_pinecone_stub()


@pytest.fixture(autouse=True)
def _stabilize():
    _install_pinecone_stub(force=True)
    yield


# 4. ---------- SKU2 Core Verification Components ----------
# Updated import paths to reflect the new backend/ structure
from services.key_registry import InMemoryKeyRegistry
from services.replay_guard import RedisReplayGuard
from services.verifier import Verifier
from utils.crypto import base64url_decode_nopad_strict, base64url_encode_nopad

# Deterministic test keys for reproducibility
PRIV_KEY = "AjSEN1kUNr43y91Yu15fugJehnN21R35DyaAKlWMlXY"
PUB_KEY = "KvtQBZ-pICIRTQxqmp1clojeJhg6vO0nrpJpVfU90f0"
KID = "test-key-01"

# Vectors directory (Ensure this exists in backend/data/vectors)
VECTORS_DIR = ROOT / "data" / "vectors"


class MockRedis:
    """In-memory mock for Redis replay protection."""

    def __init__(self):
        self.store = {}

    def set(self, key, value, nx=False, ex=0):
        if nx and key in self.store:
            return None
        self.store[key] = value
        return True


@pytest.fixture
def private_key():
    priv_bytes = base64url_decode_nopad_strict(PRIV_KEY)
    return ed25519.Ed25519PrivateKey.from_private_bytes(priv_bytes)


@pytest.fixture
def public_key():
    pub_bytes = base64url_decode_nopad_strict(PUB_KEY)
    return ed25519.Ed25519PublicKey.from_public_bytes(pub_bytes)


@pytest.fixture
def registry(public_key):
    reg = InMemoryKeyRegistry()
    # Register test tenant and service for SKU2 logic
    reg.add_key(KID, "tenant-1", "service-a", public_key)
    reg.set_active("tenant-1", "service-a", KID)
    return reg


@pytest.fixture
def mock_redis():
    return MockRedis()


@pytest.fixture
def replay_guard(mock_redis):
    return RedisReplayGuard(mock_redis)


@pytest.fixture
def verifier(registry, replay_guard):
    return Verifier(registry, replay_guard)


# 5. ---------- Shared Test Utilities ----------


def load_vector(name: str) -> dict:
    """Load a test vector JSON file from the vectors directory."""
    vector_path = VECTORS_DIR / name
    if not vector_path.exists():
        pytest.fail(f"Test vector not found at {vector_path}")
    with open(vector_path) as f:
        return json.load(f)


def sign_payload(payload: dict, private_key) -> dict:
    """Sign a payload and attach metadata for verification tests (v1.2)."""
    import copy
    import json

    # Canonicalize: remove sig fields if present (they shouldn't be in unsigned, but safety)
    r = copy.deepcopy(payload)
    r.pop("signature", None)
    r.pop("signer_pubkey", None)

    # Simple canonicalization for tests (matches Artifact 6 logic roughly)
    # Note: Logic must match what Verifier expects.
    # If Verifier uses a specific canonicalization, we must match it.
    # For now, we assume simple json dump with sort_keys.
    # BUT, wait. The test verification uses `calculate_digest` from utils.crypto.
    # We should use that.

    # v1.2 Signing: Sign the canonical UTF-8 bytes directly
    canonical_json = json.dumps(r, sort_keys=True, separators=(",", ":"))
    canonical_bytes = canonical_json.encode("utf-8")

    sig_bytes = private_key.sign(canonical_bytes)
    sig_str = base64url_encode_nopad(sig_bytes)

    # Attach flat signature and pubkey (derived from private key)
    # We need the pubkey string.
    pub_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    pub_str = base64url_encode_nopad(pub_bytes)

    r["signature"] = sig_str
    r["signer_pubkey"] = pub_str

    return r
