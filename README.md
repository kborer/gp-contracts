# gp-contracts

Shared, stdlib-only wire contract (`gp-bundle/v1`) for the glucosepane modeling tool suite (`age-ms-bridge`, `collaselect`, `crosslinkforge`, `fibrilgate`, `severscreen`).

> **Status:** Provisional research software infrastructure. Defines deterministic serialization, bundle verification, and safe-I/O contracts only; makes no claim of validated chemistry, efficacy, or clinical readiness.

## Modules

- `canonical` — deterministic JSON byte encoding and strict parsing (`loads_strict`, `sha256_bytes`)
- `envelope` — closed stdlib validators for shared wire objects
- `bundle` — immutable bundle publishing and complete on-disk inventory verification (`write_bundle`, `verify_bundle`)
- `io_safe` — descriptor-relative file I/O with symlink protection
- `security` — export content checks, logical path validation, and `ExitCode`
- `units` — pinned conversion constants for energy and distance receipts

## Install

```bash
pip install gp-contracts
```

## License

Apache-2.0. See [LICENSE](LICENSE).
