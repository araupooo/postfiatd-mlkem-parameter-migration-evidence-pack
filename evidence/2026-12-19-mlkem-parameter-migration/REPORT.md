# Postfiatd ML-KEM parameter migration evidence pack

Date: 2026-12-19
Pinned public source: postfiatorg/postfiatd commit
`0085a1ff885d6a446369cf73a4430f75af22be55`. Primary parameter source:
NIST FIPS 203 (ML-KEM), Table 1 (decapsulation failure rates) and Table 3
(key/ciphertext sizes).

Labels: **verified** = exercised by the local harness model or read directly
from the pinned source/FIPS 203 tables; **documented-only** = stated in
source/docs, not exercised; **unproven** = not established here, no claim.

## Current state at the pin

- Peer transport is TLS-based: `src/xrpld/overlay/Overlay.h:68`
  (`Overlay::Setup::context`, a Boost.Asio `ssl::context`), with
  `verifyEndpoints = true` fail-closed at `Overlay.h:76`. **verified**
  (source text read at pin).
- Handshake construction/verification lives in
  `src/xrpld/overlay/detail/Handshake.h` (`makeSharedValue`,
  `buildHandshake`, `verifyHandshake`, feature-header helpers
  `makeFeaturesRequestHeader`/`peerFeatureEnabled`). **documented-only**
  (not executed).
- No ML-KEM/Kyber symbol exists in `src/xrpld/overlay/` or
  `src/xrpld/peerfinder/` at the pin (searched the pinned tree): parameter
  migration is additive work, not a configuration change. **verified**
  (absence in the searched modules at the pin; other modules not searched).

## Architecture / parameter map

| Area | ML-KEM-512 | ML-KEM-768 | ML-KEM-1024 | Label |
|---|---|---|---|---|
| security category (FIPS 203) | 1 | 3 | 5 | verified (FIPS 203) |
| encapsulation key (bytes) | 800 | 1184 | 1568 | verified (FIPS 203 Table 3) |
| decapsulation key (bytes) | 1632 | 2400 | 3168 | verified (FIPS 203 Table 3) |
| ciphertext (bytes) | 768 | 1088 | 1568 | verified (FIPS 203 Table 3) |
| shared secret (bytes) | 32 | 32 | 32 | verified (FIPS 203 Table 3) |
| ek+ct wire bytes (harness `parameter_wire_sizing`) | 1568 | 2272 | 3136 | verified (local model) |
| hybrid X25519+ML-KEM flight bytes (harness `hybrid_handshake_bandwidth`) | 1632 | 2336 | 3200 | verified (local model) |
| decapsulation failure rate (FIPS 203 Table 1) | 2^-138.8 | 2^-164.8 | 2^-174.8 | verified (FIPS 203) |
| log2 expected failures at 2^64 decapsulations (harness `failure_bound_log2_at_2pow64`) | -74.8 | -100.8 | -110.8 | verified (local arithmetic) |
| fits overlay read buffer 16384 B (`detail/Tuning.h:65`) and 64 MiB cap (`Message.h:34`) | yes | yes | yes | verified (local model `oversized_handshake_headroom`) |
| hybrid combiner design | X25519 + ML-KEM-512, KDF over both secrets with domain-separation label | X25519 + ML-KEM-768 (recommended default), label `postfiatd-hybrid-x25519-mlkem768-v1` in the model | X25519 + ML-KEM-1024 | documented-only (design proposal; no combiner exists in pinned source) |
| 768→1024 wire growth | — | baseline | +38.0% (harness `migration_wire_growth_768_to_1024_percent`) | verified (local model) |

## Negative-case matrix

| Case | Harness JSON case | Expected vs actual | Citation | Label |
|---|---|---|---|---|
| oversized handshakes | `oversized_handshake_rejection`, `oversized_handshake_headroom` | 3200 B admitted; 64 MiB dropped-oversized; all parameter flights < 16384 B read buffer | `src/xrpld/overlay/Message.h:34` (`maximiumMessageSize = megabytes(64)`), `src/xrpld/overlay/detail/Tuning.h:65` (`readBufferBytes = 16384`) | verified (local model) |
| unknown parameter negotiation | `unknown_parameter_negotiation` | ML-KEM-768 accepted; ML-KEM-2048 `rejected-unknown-parameter-set` | No negotiation symbol exists in pinned overlay/peerfinder (absence verified above); feature-header mechanism that would carry it: `src/xrpld/overlay/detail/Handshake.h` (`makeFeaturesRequestHeader`, `peerFeatureEnabled`) | verified (local model); unproven in postfiatd (not implemented at pin) |
| downgrade attempts | `downgrade_attempt_rejection` | ML-KEM-512 below a 768 floor `rejected-downgrade`; ML-KEM-1024 accepted | Same absence as above; floor policy is a design requirement, not pinned-source behavior | verified (local model); unproven in postfiatd |
| decapsulation failure handling | `decapsulation_failure_handling`, `failure_bound_negligible` | valid → shared-secret; invalid → implicit-rejection-secret (no error oracle); failure bound < 2^-64 even at 2^64 decapsulations for every set | FIPS 203 implicit rejection and Table 1 failure rates; no decapsulation code in pinned overlay/peerfinder | verified (local model + FIPS 203); unproven in postfiatd |

## Harness

`harness/model.py`: standard-library-only, offline, no ML-KEM implementation,
no secrets. JSON summary with expected vs actual and pass/fail per case,
non-zero exit on failure. Cases: `parameter_wire_sizing`,
`hybrid_handshake_bandwidth`, `oversized_handshake_headroom`,
`oversized_handshake_rejection`, `unknown_parameter_negotiation`,
`downgrade_attempt_rejection`, `failure_bound_log2_at_2pow64`,
`failure_bound_negligible`, `decapsulation_failure_handling`,
`hybrid_combiner_output`, `migration_wire_growth_768_to_1024_percent`.
Output: `logs/harness.json`, `logs/harness.log`.

## What this does not prove

- No ML-KEM implementation was run; sizing/bandwidth/negotiation/failure
  arithmetic is a local model, not a cryptographic execution.
- No live-network, production, validator-safety, or broader security claim:
  handshake latency, fragmentation behavior, middlebox tolerance, and
  downgrade resistance of a real deployment are unproven.
- The hybrid combiner and negotiation floor are design proposals; pinned
  postfiatd has no ML-KEM negotiation to evaluate.
- Source search covered `src/xrpld/overlay/` and `src/xrpld/peerfinder/` at
  the pin only.
