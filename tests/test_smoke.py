import tempfile
import unittest
from pathlib import Path

import gp_contracts
from gp_contracts import (
    BundleFile,
    canonical_bytes,
    loads_strict,
    sha256_bytes,
    verify_bundle,
    write_bundle,
)


class SmokeTests(unittest.TestCase):
    def test_version_and_canonical_roundtrip(self):
        self.assertEqual(gp_contracts.__version__, "1.0.0")
        raw = canonical_bytes({"b": 1, "a": 2})
        self.assertEqual(raw, b'{"a":2,"b":1}\n')
        self.assertEqual(loads_strict(raw), {"a": 2, "b": 1})
        self.assertEqual(len(sha256_bytes(raw)), 64)

    def test_bundle_write_and_verify(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "bundle"
            manifest = write_bundle(
                dest,
                {
                    "schema": "example/bundle/v1",
                    "artifact_id": "example",
                    "producer": "gp-contracts-smoke",
                    "source_commit": "0" * 40,
                    "scientific_acceptance": False,
                    "classification_scope": "synthetic",
                    "evidence_class": "exploratory_in_silico",
                    "condition_scope": "none",
                    "condition_ids": [],
                    "inputs": [],
                },
                {
                    "payload.json": BundleFile(
                        data=canonical_bytes({"ok": True}),
                        role="report",
                        media_type="application/json",
                        rights_id="public-smoke",
                    )
                },
            )
            verified = verify_bundle(dest)
            self.assertEqual(verified["schema"], manifest["schema"])


if __name__ == "__main__":
    unittest.main()
