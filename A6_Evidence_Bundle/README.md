# Artifact 6 Evidence Bundle

**Prepared by:** Uditanshu Tomar
**Date:** 2026-01-30
**Branch (CI-fix):** https://github.com/kittymk7/coherence-protocol/tree/temp/a6-ci-green  
**Commit:** 2e87c8026f8ad792a8f01879ea5d765440535f8d

---

## Summary

Artifact 6 implements the **Deterministic Replay Harness** with **Cryptographic Decision Receipts (CDR)** for the Coherence Protocol. This bundle contains all evidence of successful implementation, testing, and CI validation.

---

## Bundle Contents

```
A6_Evidence_Bundle/
├── README.md                    # This file
├── tests/                       # Test files
│   ├── conftest.py              # Pytest fixtures
│   ├── test_signing.py          # Ed25519 signing tests
│   ├── test_verification.py     # Signature verification tests
│   ├── test_binding.py          # Binding integrity tests
│   ├── test_digests.py          # SHA-256 digest tests
│   ├── test_timestamps.py       # Timestamp validation tests
│   ├── test_coherence_cdp_validator.py  # CDP validator tests
│   └── test_vectors.sh          # End-to-end vector test script
├── vectors/                     # Test vectors (8 files)
│   ├── valid_gate_receipt.json
│   ├── valid_decision_receipt.json
│   ├── unsigned_cgr.json
│   ├── unsigned_cdr.json
│   ├── invalid_algo_gate_receipt.json
│   ├── invalid_binding_decision_receipt.json
│   ├── invalid_payload_gate_receipt.json
│   └── invalid_sig_gate_receipt.json
├── outputs/                     # Generated artifacts
│   ├── gate_receipt_001.json    # Sample gate receipt
│   ├── request_commit_001.json  # Request commit data
│   ├── generated_cgr.json       # Generated Coherence Gate Receipt
│   ├── decision_receipt.json    # Generated Decision Receipt
│   ├── generate_cgr.py          # CGR generation script
│   ├── replay.py                # Replay harness
│   └── verify_signature.py      # Signature verification script
├── schema/                      # Schema reference
│   └── coherence_cgr.py         # Pydantic schema (v1.2)
└── ci/                          # CI evidence
    └── CI_EVIDENCE.md           # CI pass documentation
```

---

## CI Link

**GitHub Actions Run (All Passing):**
https://github.com/kittymk7/coherence-protocol/actions/runs/21492917348

| Check | Status |
|-------|--------|
| pip (ubuntu py3.10/3.11/3.12) | PASS PASS |
| pip (macos py3.10/3.11/3.12) | PASS PASS |
| conda (ubuntu py3.10) | PASS PASS |
| docker (build + smoke) | PASS PASS |

---

## Commands Run

### 1. Run Backend Tests
```bash
cd coherence-protocol/backend
pytest tests/ -v --cov=. --cov-report=term-missing
```

### 2. Run Artifact 6 Test Vectors
```bash
cd coherence-protocol/artifacts/artifact_6
./test_vectors.sh
```

### 3. Generate Coherence Gate Receipt
```bash
python3 src/generate_cgr.py \
  --policy policies/epoch_1.json \
  --action-id "action_001" \
  --commit data/request_commit_001.json > data/generated_cgr.json
```

### 4. Run Replay Harness
```bash
python3 src/replay.py \
  --cgr data/gate_receipt_001.json \
  --commit data/request_commit_001.json \
  --policy policies/epoch_1.json > decision_receipt.json
```

### 5. Verify Signature
```bash
python3 src/verify_signature.py decision_receipt.json --cgr data/gate_receipt_001.json
```

### 6. Run Full Demo
```bash
./demo_script.sh
```

---

## Schema Reference

**Schema Version:** 1.2
**Location:** `schema/coherence_cgr.py`

Key schema components:
- `GateReceipt` - Coherence Gate Receipt with Ed25519 signature
- `DecisionReceipt` - Decision Receipt with binding proof
- `BindingProof` - 7-field binding between Gate and Decision receipts
- `Verdict` - ADMIT | ESCALATE | STOP
- Regex patterns for timestamps, digests, signatures, and public keys

---

## Test Coverage

- **Unit Tests:** 145/145 PASSED
- **Test Vectors:** 8 scenarios (valid + invalid cases)
- **Integration Tests:** Gate middleware, binding, verification
- **Coverage:** 80%+ requirement enforced by CI

---

## Repository Path

**Full repo path:**
`/Users/uditanshutomar/Desktop/Artifact6/coherence-protocol`

**Evidence bundle path:**
`/Users/uditanshutomar/Desktop/Artifact6/A6_Evidence_Bundle`

**Zip archive:**
`/Users/uditanshutomar/Desktop/Artifact6/A6_Evidence_Bundle.zip`
