# Artifact 6 QA Sign-Off Report

**QA Engineer:** Uditanshu Tomar
**Date:** 2026-01-30
**Artifact:** A6 - Replay + DecisionReceipt (Proof Primitive)
**Owner:** Tom (implementation)

---

## 1. Test Vector Results

| Vector | Scenario | Expected | Actual | Status |
|--------|----------|----------|--------|--------|
| valid_gate_receipt.json | Happy path - valid GateReceipt | PASS | PASS | PASS |
| valid_decision_receipt.json | Happy path - valid DecisionReceipt | PASS | PASS | PASS |
| invalid_sig_gate_receipt.json | Invalid signature | REJECT | REJECT | PASS |
| invalid_binding_decision_receipt.json | Binding mismatch | REJECT | REJECT | PASS |
| invalid_algo_gate_receipt.json | Invalid algorithm | REJECT | REJECT | PASS |
| invalid_payload_gate_receipt.json | Invalid payload | REJECT | REJECT | PASS |
| unsigned_cgr.json | Missing signature | REJECT | REJECT | PASS |
| unsigned_cdr.json | Missing signature | REJECT | REJECT | PASS |

**Vector Summary:** 8/8 PASSED

---

## 2. Vocabulary Compliance Check

**Requirement:** External verdicts must be ADMIT | ESCALATE | STOP only (no HALT, DEFER, APPROVE)

| Check | Location | Status |
|-------|----------|--------|
| Verdict enum | schema/coherence_cgr.py:16-19 | PASS ADMIT, ESCALATE, STOP only |
| DecisionReceipt.verdict | schema/coherence_cgr.py:90 | PASS Uses Verdict enum |
| Test fixtures | vectors/*.json | PASS No invalid verdicts |
| Output receipts | outputs/decision_receipt.json | PASS Uses ADMIT |

**Vocabulary Summary:** PASS COMPLIANT - No invalid verdicts (HALT/DEFER/APPROVE) found

---

## 3. Schema v1.2 Compliance

| Field | Requirement | Status |
|-------|-------------|--------|
| version | Literal["1.2"] | PASS |
| signature | base64url unpadded (86 chars) | PASS |
| signer_pubkey | base64url unpadded (43 chars) | PASS |
| issued_at | RFC3339 UTC milliseconds | PASS |
| expires_at | RFC3339 UTC milliseconds | PASS |
| binding_proof | 7-field binding (aud, tenant_id, subject.action_id, subject.action_digest, policy.policy_digest, policy.epoch, policy.version) | PASS |
| verdict | ADMIT \| ESCALATE \| STOP | PASS |

**Schema Summary:** PASS COMPLIANT with v1.2

---

## 4. Definition of Done Checklist

| Requirement | Status |
|-------------|--------|
| Replay function accepts gate_receipt_id + atomic_request | PASS |
| Returns DecisionReceipt or error | PASS |
| Exact-match enforcement on all 7 binding fields | PASS |
| Determinism: same inputs → same verdict | PASS |
| Ed25519-sha256 signatures verify | PASS |
| All timestamps UTC, RFC3339 | PASS |
| Three+ test vectors pass | PASS (8 vectors) |
| Demo script runs end-to-end | PASS |

---

## 5. CI Verification

**Run:** https://github.com/kittymk7/coherence-protocol/actions/runs/21492917348

| Job Matrix | Status |
|------------|--------|
| pip (ubuntu, py3.10-3.12) | PASS PASS |
| pip (macos, py3.10-3.12) | PASS PASS |
| conda (ubuntu, py3.10) | PASS PASS |
| docker (build + smoke) | PASS PASS |

**CI Summary:** 8/8 jobs PASSED

---

## 6. Final Sign-Off

| Category | Result |
|----------|--------|
| Test Vectors | PASS PASS (8/8) |
| Vocabulary Compliance | PASS PASS |
| Schema v1.2 Compliance | PASS PASS |
| Definition of Done | PASS PASS |
| CI Pipeline | PASS PASS |

### **OVERALL STATUS: PASS APPROVED**

---

**Signed:** Uditanshu Tomar
**Date:** 2026-01-30
**PR:** https://github.com/kittymk7/coherence-protocol/pull/40
