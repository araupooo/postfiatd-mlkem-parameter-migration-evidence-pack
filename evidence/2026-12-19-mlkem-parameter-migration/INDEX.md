# Index — 2026-12-19 ML-KEM parameter migration

- [REPORT.md](REPORT.md) — architecture/parameter map, negative-case
  matrix, harness description, "What this does not prove".
- [harness/model.py](harness/model.py) — deterministic standard-library-only
  model: sizing, hybrid bandwidth, oversized rejection, unknown-parameter
  and downgrade rejection, failure-bound arithmetic, implicit-rejection
  handling model.
- [logs/harness.json](logs/harness.json) — machine-readable summary
  (expected vs actual, pass/fail, overall pass).
- [logs/harness.log](logs/harness.log) — unedited harness run output.
- [MANIFEST.sha256](MANIFEST.sha256) — SHA-256 manifest for this directory.
- [clean-clone-transcript.txt](clean-clone-transcript.txt) — clean-clone
  re-run transcript.
- Repository CI: `.github/workflows/ci.yml` runs the harness, verifies the
  manifest, proves one-byte tamper detection, and performs a public
  clean-clone check at the exact submitted commit.

Run locally:

```sh
python3 harness/model.py
sha256sum -c MANIFEST.sha256
```
