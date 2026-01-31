#!/bin/bash

# Test Vectors for Artifact 6
# 1. Happy Path (ADMIT)
# 2. Binding Mismatch (FAIL)
# 3. Policy Violation (STOP)

echo "--- Running Test Vectors ---"

# Configuration
PYTHON_CMD="${PYTHON_CMD:-python3}"

# Setup
cp data/request_commit_001.json commit_ok.json
echo '{"action_id": "WRONG_ID", "drift_score": 0.1}' > commit_bad_binding.json
echo '{"action_id": "commit-001", "drift_score": 0.9}' > commit_violation.json

# Test 1: Happy Path
echo "[TEST 1] Happy Path..."
if $PYTHON_CMD src/replay.py --cgr data/gate_receipt_001.json --commit commit_ok.json --policy policies/epoch_1.json > /dev/null; then
    echo "PASS: Replay succeeded as expected."
else
    echo "FAIL: Replay failed unexpectedly."
    exit 1
fi

# Test 2: Binding Fail
echo "[TEST 2] Binding Mismatch..."
if ! $PYTHON_CMD src/replay.py --cgr data/gate_receipt_001.json --commit commit_bad_binding.json --policy policies/epoch_1.json 2>/dev/null; then
    echo "PASS: Replay rejected binding mismatch (exit code !0)."
else
    echo "FAIL: Replay ALLOWED binding mismatch!"
    exit 1
fi

# Test 3: Policy Violation (Stop) -> Should execute but return STOP verdict
# Requirement: CGR must match commit_violation.json digest for strict binding.
echo "[TEST 3] Policy Violation..."

# 1. Calculate digest of commit_violation.json
VIOLATION_DIGEST=$($PYTHON_CMD -c "import json, hashlib; print('sha256:' + hashlib.sha256(json.dumps(json.load(open('commit_violation.json')), separators=(',', ':'), sort_keys=True).encode('utf-8')).hexdigest())")

# 2. Create CGR bound to this digest
sed "s|sha256:0687ca68bbdcfbb4c87a3907fe394d59a72ef8238a479c4286ae0100a99d312e|$VIOLATION_DIGEST|" data/gate_receipt_001.json > cgr_violation.json

# 3. Run Replay
$PYTHON_CMD src/replay.py --cgr cgr_violation.json --commit commit_violation.json --policy policies/epoch_1.json > cdr_stop.json
VERDICT=$(cat cdr_stop.json | grep "STOP")
if [ -n "$VERDICT" ]; then
    echo "PASS: Verdict is STOP."
else
    echo "FAIL: Verdict is not STOP."
    exit 1
fi

rm cgr_violation.json

# Test 4: Expiration (Security Requirement)
echo "[TEST 4] Expiration Check..."
# Create Expired CGR (Yesterday)
YESTERDAY=$(date -v-1d -u +"%Y-%m-%dT%H:%M:%S.000Z" 2>/dev/null || date -u -d "yesterday" +"%Y-%m-%dT%H:%M:%S.000Z")
sed "s/\"expires_at\": \".*\"/\"expires_at\": \"$YESTERDAY\"/" data/gate_receipt_001.json > cgr_expired.json

if ! $PYTHON_CMD src/replay.py --cgr cgr_expired.json --commit commit_ok.json --policy policies/epoch_1.json 2>/dev/null; then
    echo "PASS: Replay rejected expired receipt."
else
echo "FAIL: Replay ALLOWED expired receipt!"
    exit 1
fi
rm cgr_expired.json

# Test 5: Policy Swap Attack (Security Requirement)
echo "[TEST 5] Policy Swap Attack..."
# Create a modified policy (same structure, different values -> different digest)
sed 's/"admit": 0.3/"admit": 1.0/' policies/epoch_1.json > policies/policy_swap.json

# Run replay with VALID CGR (bound to epoch_1) but MALICIOUS Policy
if ! $PYTHON_CMD src/replay.py --cgr data/gate_receipt_001.json --commit commit_ok.json --policy policies/policy_swap.json 2>/dev/null; then
    echo "PASS: Replay detected policy mismatch."
else
    echo "FAIL: Replay ALLOWED policy swap!"
    rm policies/policy_swap.json
    exit 1
fi
rm policies/policy_swap.json

echo "--- All Vectors Passed ---"
rm commit_ok.json commit_bad_binding.json commit_violation.json cdr_stop.json
