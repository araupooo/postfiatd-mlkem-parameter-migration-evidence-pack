# Postfiatd ML-KEM parameter migration evidence pack

ML-KEM-512/768/1024 migration assessment for postfiatd peer transport at a
pinned public commit: key/ciphertext sizing, handshake bandwidth,
decapsulation failure-rate bounds, hybrid combiner design, and a
deterministic local model of sizing, bandwidth, negotiation/downgrade
rejection, and failure-bound arithmetic.

Latest evidence: `evidence/2026-12-19-mlkem-parameter-migration/`
(report, index, harness, logs, SHA-256 manifest, clean-clone transcript).

CI runs the harness, verifies the manifest, proves one-byte tamper
detection, and re-runs everything from a public clean clone at the exact
commit.
