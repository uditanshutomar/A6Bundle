import argparse
import base64
import json
import logging
import os
import sys
from datetime import datetime, timezone
import hashlib

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

# Initialize Logging
logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")
logger = logging.getLogger(__name__)

# --- Configuration ---
POLICIES_DIR = "./policies"
PRIVATE_KEY_PATH = "private_key.pem"  # For demo purposes, we might generate/load one

# --- Helper Functions ---

def base64url_encode(data: bytes) -> str:
    """Base64URL encode without padding."""
    return base64.urlsafe_b64encode(data).decode('utf-8').rstrip('=')

def calculate_digest(data: dict) -> bytes:
    """Calculate SHA-256 digest of canonicalized JSON."""
    canonical_json = json.dumps(data, separators=(',', ':'), sort_keys=True).encode('utf-8')
    return hashlib.sha256(canonical_json).digest()

def load_json(path):
    try:
        with open(path, 'r') as f:
            return json.load(f)
    except FileNotFoundError:
        logger.error(f"File not found: {path}")
        sys.exit(1)
    except json.JSONDecodeError:
        logger.error(f"Invalid JSON: {path}")
        sys.exit(1)

def evaluate_policy(policy_data: dict, input_data: dict) -> str:
    """
    Evaluate policy based on drift score thresholds.
    """
    try:
        thresholds = policy_data.get("thresholds", {})
        admit_limit = thresholds.get("admit", 0.3)
        escalate_limit = thresholds.get("escalate", 0.7)
        
        # Get drift_score from input commit
        drift_score = input_data.get("commit", {}).get("drift_score", 1.0)
        
        logger.info(f"Policy Check: drift_score={drift_score}, admit={admit_limit}, escalate={escalate_limit}")
        
        if drift_score <= admit_limit:
            return "ADMIT"
        elif drift_score <= escalate_limit:
            return "ESCALATE"
        else:
            return "STOP"
            
    except Exception as e:
        logger.error(f"Policy evaluation error: {e}")
        return "STOP"

# --- Main Replay Logic ---

def run_replay(gate_receipt_path, request_commit_path, policy_path):
    logger.info("Starting Replay Execution...")

    # 1. Load Inputs
    cgr = load_json(gate_receipt_path)
    commit = load_json(request_commit_path)
    policy = load_json(policy_path)

    # 2. Binding Validation (The 7 Fields)
    # In a real replay, we'd verify the CGR signature first. Skipping for harness demo focus.
    
    # v1.2 Binding Checks
    
    # Check 1: Expiration (Security Requirement)
    expires_at_str = cgr.get("expires_at", "")
    if expires_at_str:
        # Normalize Z to +00:00 for fromisoformat compatibility
        dt_str = expires_at_str.replace("Z", "+00:00")
        try:
            expires_at = datetime.fromisoformat(dt_str)
            if expires_at <= datetime.now(timezone.utc):
                logger.error(f"Gate Receipt Expired! expires_at={expires_at_str}")
                sys.exit(1)
        except ValueError:
            logger.error(f"Invalid expires_at format: {expires_at_str}")
            sys.exit(1)

    # Check 2: Action ID
    if cgr["subject"]["action_id"] != commit["action_id"]:
        logger.error("Binding Mismatch: action_id")
        sys.exit(1)

    # Check 2: Action Digest (Strict Binding)
    # We must confirm that the 'commit' file content actually generates the 'action_digest'
    # claimed in the Gate Receipt. This prevents substituting a different commit with the same ID.
    
    # Calculate SHA-256 of the canonical commit JSON
    commit_digest_bytes = calculate_digest(commit)
    calculated_digest = "sha256:" + commit_digest_bytes.hex()
    
    expected_digest = cgr["subject"]["action_digest"]
    
    if calculated_digest != expected_digest:
        logger.error(f"Digest Mismatch! Calculated: {calculated_digest}, Expected: {expected_digest}")
        sys.exit(1) 

    # Check 3: Policy Digest (Strict Binding)
    # Ensure the policy file used for re-evaluation matches the policy bound in the Gate Receipt.
    policy_digest_bytes = calculate_digest(policy)
    calculated_policy_digest = "sha256:" + policy_digest_bytes.hex()
    
    expected_policy_digest = cgr["policy"]["policy_digest"]
    
    if calculated_policy_digest != expected_policy_digest:
        logger.error(f"Policy Verification Failed! Provided policy does not match CGR.\nCalculated: {calculated_policy_digest}\nExpected:   {expected_policy_digest}")
        sys.exit(1)

    logger.info("Binding checks passed.")

    # 3. Policy Evaluation
    verdict = evaluate_policy(policy, {"commit": commit, "user": cgr["subject"]})
    logger.info(f"Verdict: {verdict}")

    # 4. Construct DecisionReceipt (Unsigned)
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    
    # Generate deterministic ID (e.g., hash of CGR ID + Verdict)
    receipt_id_seed = f"{cgr['receipt_id']}:{verdict}".encode()
    receipt_id = "cdr-" + hashlib.sha256(receipt_id_seed).hexdigest()[:16]

    unsigned_cdr = {
        "receipt_type": "DecisionReceipt",
        "version": "1.2",
        "receipt_id": receipt_id,
        "issued_at": now_iso,
        "gate_receipt_id": cgr["receipt_id"],
        "verdict": verdict,
        "binding_proof": {
            "aud": cgr["aud"],
            "tenant_id": cgr["tenant_id"],
            "subject": cgr["subject"],
            "policy": cgr["policy"]
        },
        # "reason": "Policy threshold exceeded" if verdict == "STOP" else None
    }
    
    if verdict == "STOP":
        unsigned_cdr["reason"] = "Policy violation"

    # 5. Signing (Ed25519)
    # Generate ephemeral key for demo if not exists
    if not os.path.exists(PRIVATE_KEY_PATH):
        logger.info("Generating new Ed25519 keypair for Replay...")
        priv_key = ed25519.Ed25519PrivateKey.generate()
        with open(PRIVATE_KEY_PATH, "wb") as f:
            f.write(priv_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption()
            ))
    else:
        with open(PRIVATE_KEY_PATH, "rb") as f:
            priv_key = serialization.load_pem_private_key(f.read(), password=None)

    # Sign constructed CDR (Direct Byte Signing)
    # Ensure we work on a copy to avoid mutating the original object (though here unsigned_cdr is fresh)
    signing_payload = unsigned_cdr.copy()

    # Canonicalize: Sort keys, compact JSON, UTF-8 encode
    # "Standard Lib Only" approach: functional equivalent to JCS for simple objects
    canonical_json = json.dumps(
        signing_payload, 
        sort_keys=True, 
        separators=(',', ':')
    )
    canonical_bytes = canonical_json.encode('utf-8')

    # Sign the bytes DIRECTLY (No pre-hashing)
    signature = priv_key.sign(canonical_bytes)
    
    pub_key = priv_key.public_key()
    pub_bytes = pub_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )

    # Attach Signature & PubKey
    final_cdr = unsigned_cdr.copy()
    final_cdr["signature"] = base64url_encode(signature)
    final_cdr["signer_pubkey"] = base64url_encode(pub_bytes)

    # 6. Output
    print(json.dumps(final_cdr, indent=2))
    logger.info(f"DecisionReceipt generated: {receipt_id}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Deterministic Replay Harness")
    parser.add_argument("--cgr", required=True, help="Path to GateReceipt")
    parser.add_argument("--commit", required=True, help="Path to Request Commit")
    parser.add_argument("--policy", required=True, help="Path to Policy definition")
    
    args = parser.parse_args()
    run_replay(args.cgr, args.commit, args.policy)
