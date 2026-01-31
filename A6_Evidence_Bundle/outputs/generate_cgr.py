import argparse
import json
import hashlib
import secrets
import sys
from datetime import datetime, timedelta, timezone
import base64

from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization

"""
--- Component: Dynamic Gate Receipt Generator ---

Why do we need this?
1. Expiration Management: 
   Gate Receipts include an 'expires_at' timestamp. Static JSON fixtures will eventually expire,
   causing the Replay Harness to reject them. This script generates a FRESH receipt (valid for 1 hour)
   every time the demo runs.

2. Strict Binding Calculation:
   The Replay Harness strictly enforces that the 'action_digest' in the Gate Receipt MATCHES
   the SHA-256 hash of the Commit file. If you modify the Commit (e.g., changing drift_score),
   a static Gate Receipt would fail binding checks. This script calculates the correct digest
   from the provided commit file on the fly.

Usage:
   python3 generate_cgr.py --commit <path> --policy <path> --out <path>
"""

# Shared canonicalization settings for consistency with Replay Harness
JSON_OPTS = {'separators': (',', ':'), 'sort_keys': True}

def base64url_encode(data: bytes) -> str:
    """Base64URL encode without padding."""
    return base64.urlsafe_b64encode(data).decode('utf-8').rstrip('=')

def calculate_digest(data: dict) -> bytes:
    """Calculate SHA-256 digest of canonicalized JSON."""
    canonical_json = json.dumps(data, **JSON_OPTS).encode('utf-8')
    return hashlib.sha256(canonical_json).digest()

def load_json(path: str) -> dict:
    """Safely load JSON file."""
    try:
        with open(path, 'r') as f:
            return json.load(f)
    except FileNotFoundError:
        print(f"Error: File not found: {path}", file=sys.stderr)
        sys.exit(1)
    except json.JSONDecodeError:
        print(f"Error: Invalid JSON in {path}", file=sys.stderr)
        sys.exit(1)

def generate_cgr(commit_path: str, policy_path: str, output_path: str):
    # 1. Load Inputs
    commit = load_json(commit_path)
    policy_data = load_json(policy_path)

    # 2. Calculate Digests for Binding
    commit_digest = "sha256:" + calculate_digest(commit).hex()
    policy_digest = "sha256:" + calculate_digest(policy_data).hex()

    # 3. Create CGR
    now = datetime.now(timezone.utc)
    expires = now + timedelta(hours=1)
    
    # Generate random 8-char ID using secure source
    random_suffix = secrets.token_hex(4)
    
    cgr = {
        "receipt_id": f"cgr-gen-{random_suffix}",
        "receipt_type": "GateReceipt",
        "version": "1.2",
        "issued_at": now.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
        "expires_at": expires.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
        "aud": "demo-aud",
        "tenant_id": "demo-tenant",
        "subject": {
            "action_id": commit.get("action_id", "unknown"),
            "action_digest": commit_digest
        },
        "policy": {
            "policy_digest": policy_digest,
            "epoch": 1,
            "version": "1.0.0"
        }
    }

    # 4. Sign (Fresh Key)
    priv_key = ed25519.Ed25519PrivateKey.generate()
    
    # Canonicalize and Sign
    # Note: We sign the canonical bytes of the full object (excluding sig fields, which aren't there yet)
    canonical_bytes = json.dumps(cgr, **JSON_OPTS).encode('utf-8')
    
    signature = priv_key.sign(canonical_bytes)
    pub_bytes = priv_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )

    cgr["signature"] = base64url_encode(signature)
    cgr["signer_pubkey"] = base64url_encode(pub_bytes)

    # 5. Output
    try:
        with open(output_path, 'w') as f:
            json.dump(cgr, f, indent=2)
        
        print(f"Generated fresh GateReceipt: {output_path}")
        print(f"  - Action Digest: {commit_digest}")
        print(f"  - Policy Digest: {policy_digest}")
        print(f"  - Expires At:    {cgr['expires_at']}")
        
    except IOError as e:
        print(f"Error writing output: {e}", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Generate dynamic Gate Receipt for Coherence Artifact 6")
    parser.add_argument("--commit", required=True, help="Path to request commit JSON")
    parser.add_argument("--policy", required=True, help="Path to policy JSON")
    parser.add_argument("--out", required=True, help="Output path for generated CGR")
    args = parser.parse_args()
    
    generate_cgr(args.commit, args.policy, args.out)
