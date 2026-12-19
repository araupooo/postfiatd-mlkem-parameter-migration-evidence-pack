#!/usr/bin/env python3
"""Deterministic local model for ML-KEM parameter-set migration sizing.

Standard library only. No network, no live peers, no secrets, and no ML-KEM
implementation: this exercises sizing/bandwidth/negotiation/failure-bound
arithmetic only.

FIPS 203 values (Table 1 failure rates, Table 3 sizes in bytes):
  ML-KEM-512 : ek 800,  dk 1632, ct 768,  ss 32, delta 2^-138.8, category 1
  ML-KEM-768 : ek 1184, dk 2400, ct 1088, ss 32, delta 2^-164.8, category 3
  ML-KEM-1024: ek 1568, dk 3168, ct 1568, ss 32, delta 2^-174.8, category 5
postfiatd overlay bounds mirrored from pinned source:
  maximiumMessageSize = 64 MiB (src/xrpld/overlay/Message.h:34)
  readBufferBytes = 16384 (src/xrpld/overlay/detail/Tuning.h:65)
"""
import json
import math
import sys

PARAMS = {
    "ML-KEM-512": {"ek": 800, "dk": 1632, "ct": 768, "ss": 32,
                   "delta_exp": -138.8, "category": 1},
    "ML-KEM-768": {"ek": 1184, "dk": 2400, "ct": 1088, "ss": 32,
                   "delta_exp": -164.8, "category": 3},
    "ML-KEM-1024": {"ek": 1568, "dk": 3168, "ct": 1568, "ss": 32,
                    "delta_exp": -174.8, "category": 5},
}
MAX_MESSAGE = 64 * 1024 * 1024
READ_BUFFER = 16384
X25519_SHARE = 32  # classical hybrid component size, bytes


def run_cases():
    cases = []

    def record(name, expected, actual):
        cases.append({"case": name, "expected": expected,
                      "actual": actual, "pass": expected == actual})

    # Sizing: ek+ct wire bytes per parameter set.
    record("parameter_wire_sizing",
           {"ML-KEM-512": 1568, "ML-KEM-768": 2272, "ML-KEM-1024": 3136},
           {k: v["ek"] + v["ct"] for k, v in PARAMS.items()})

    # Bandwidth accounting: hybrid X25519+ML-KEM handshake share bytes
    # (client ek + X25519 share, server ct + X25519 share).
    record("hybrid_handshake_bandwidth",
           {"ML-KEM-512": 1632, "ML-KEM-768": 2336, "ML-KEM-1024": 3200},
           {k: v["ek"] + v["ct"] + 2 * X25519_SHARE
            for k, v in PARAMS.items()})

    # Oversized handshakes: every parameter set's hybrid flight fits the
    # overlay read buffer and is far below the 64 MiB message cap.
    record("oversized_handshake_headroom",
           [True, True, True],
           [v["ek"] + v["ct"] + 2 * X25519_SHARE < READ_BUFFER
            and v["ek"] + v["ct"] < MAX_MESSAGE for v in PARAMS.values()])

    def admit_handshake(size):
        return "dropped-oversized" if size >= MAX_MESSAGE else "admitted"

    record("oversized_handshake_rejection",
           ["admitted", "dropped-oversized"],
           [admit_handshake(3200), admit_handshake(MAX_MESSAGE)])

    # Negotiation: only known parameter sets at/above the local floor.
    floor = 768

    def negotiate(offered):
        known = {"ML-KEM-512": 512, "ML-KEM-768": 768, "ML-KEM-1024": 1024}
        if offered not in known:
            return "rejected-unknown-parameter-set"
        if known[offered] < floor:
            return "rejected-downgrade"
        return "accepted-" + offered

    record("unknown_parameter_negotiation",
           ["accepted-ML-KEM-768", "rejected-unknown-parameter-set"],
           [negotiate("ML-KEM-768"), negotiate("ML-KEM-2048")])

    record("downgrade_attempt_rejection",
           ["rejected-downgrade", "accepted-ML-KEM-1024"],
           [negotiate("ML-KEM-512"), negotiate("ML-KEM-1024")])

    # Failure-bound arithmetic: expected failures in 2^64 decapsulations,
    # as log2 bound (64 + delta_exp), all far below 2^-64.
    record("failure_bound_log2_at_2pow64",
           {"ML-KEM-512": -74.8, "ML-KEM-768": -100.8, "ML-KEM-1024": -110.8},
           {k: round(64 + v["delta_exp"], 1) for k, v in PARAMS.items()})

    record("failure_bound_negligible",
           [True, True, True],
           [64 + v["delta_exp"] < -64 for v in PARAMS.values()])

    # Decapsulation failure handling: implicit rejection model — invalid
    # ciphertext yields a pseudorandom-looking secret, never an error
    # oracle; honest failure probability is the FIPS 203 delta above.
    def decapsulate(valid):
        return "shared-secret" if valid else "implicit-rejection-secret"

    record("decapsulation_failure_handling",
           ["shared-secret", "implicit-rejection-secret"],
           [decapsulate(True), decapsulate(False)])

    # Combiner: hybrid secret length and domain separation label model.
    record("hybrid_combiner_output",
           {"ss_bytes": 32, "label": "postfiatd-hybrid-x25519-mlkem768-v1"},
           {"ss_bytes": PARAMS["ML-KEM-768"]["ss"],
            "label": "postfiatd-hybrid-" + "x25519-mlkem768-v1"})

    # Migration delta: 768 -> 1024 wire growth percent.
    record("migration_wire_growth_768_to_1024_percent",
           38.0,
           round(100 * (3136 - 2272) / 2272, 1))

    overall = all(c["pass"] for c in cases)
    return {"cases": cases, "overall_pass": overall}


def main():
    summary = run_cases()
    print(json.dumps(summary, indent=2, sort_keys=True))
    if not summary["overall_pass"]:
        print("HARNESS ABORT: one or more cases failed", file=sys.stderr)
        return 1
    print("HARNESS PASS: all cases passed", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
