## Summary

What changes, and why.

## Evidence

- [ ] All tests pass locally (`ctest --test-dir build --output-on-failure --parallel 4`)
- [ ] New or changed behaviour has a test; a bug fix has a test that fails without it
- [ ] Algorithm changes reproduce published vectors (ACVP / official KATs / RFC / Wycheproof); sources recorded in `tests/kat/`
- [ ] Secret-dependent code is constant time (ctgrind gate, `tests/ct/`); declassifications are commented
- [ ] Secrets in temporary buffers are wiped on every exit path
- [ ] Vendored code goes through a `vendor_*.py` script, with provenance in its `README.md` and `third_party.json`
- [ ] Public API changes are documented and follow `docs/STABILITY.md`
- [ ] `CHANGELOG.md` updated under `[Unreleased]` (breaking changes marked)

See [CONTRIBUTING.md](../CONTRIBUTING.md).
