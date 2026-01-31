import argparse
import json
import sys
import os

# Add backend to path to reuse Verifier logic
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '../../../backend')))

from services.verifier import Verifier
from services.key_registry import InMemoryKeyRegistry
from services.replay_guard import ReplayGuard
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from utils.crypto import base64url_decode_nopad_strict

class MockReplayGuard(ReplayGuard):
    def check_and_mark_replay(self, receipt_id: str, nonce: str, ttl_seconds: int) -> bool:
        return True
    
    def check_and_mark_replay_decision(self, decision_receipt_id: str, ttl_seconds: int) -> bool:
        return True

def verify_receipt(receipt_path, gate_receipt_path=None):
    with open(receipt_path, 'r') as f:
        receipt = json.load(f)

    # Setup Verifier with Mock Registry
    # For verification of self-signed replay receipts, we must trust the signer_pubkey in usage context
    # OR broadly allow the key.
    # For this tool, we extract the key from the receipt and "trust" it to verify the crypto mechanics.
    
    registry = InMemoryKeyRegistry()
    
    # Auto-trust the key in the receipt for this standalone check
    if "signer_pubkey" in receipt:
        pub_bytes = base64url_decode_nopad_strict(receipt["signer_pubkey"])
        pub_key = Ed25519PublicKey.from_public_bytes(pub_bytes)
        
        # We assume context is valid for binding logic
        t_id = receipt.get("tenant_id") or receipt.get("binding_proof", {}).get("tenant_id", "t1")
        a_id = receipt.get("aud") or receipt.get("binding_proof", {}).get("aud", "a1")
        
        registry.add_key("test-kid", t_id, a_id, pub_key)
        registry.set_active(t_id, a_id, "test-kid")
    
    comparator = MockReplayGuard() 
    verifier = Verifier(registry, comparator)

    if receipt["receipt_type"] == "DecisionReceipt":
        if not gate_receipt_path:
            print("Error: GateReceipt required to verify DecisionReceipt")
            sys.exit(1)
        
        with open(gate_receipt_path, 'r') as f:
            cgr = json.load(f)
            
        success = verifier.verify_decision_receipt(receipt, cgr)
        print(f"DecisionReceipt Verification: {'PASS' if success else 'FAIL'}")
    
    elif receipt["receipt_type"] == "GateReceipt":
        result = verifier.verify_gate_receipt(receipt)
        print(f"GateReceipt Verification: {result.status} (Success={result.success})")

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("receipt", help="Path to receipt JSON")
    parser.add_argument("--cgr", help="Path to GateReceipt (for CDR verification)")
    args = parser.parse_args()
    
    verify_receipt(args.receipt, args.cgr)
