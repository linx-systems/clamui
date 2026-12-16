"""Tests for the Cargo version matching in generate-dependency-inventory.py.

Expected results come from Rust's semver crate 1.0.28, which Cargo uses.
Run with: python3 -I scripts/tests/test_dependency_inventory.py
"""

import importlib.util
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "generate-dependency-inventory.py"
spec = importlib.util.spec_from_file_location("inventory", SCRIPT)
inventory = importlib.util.module_from_spec(spec)
spec.loader.exec_module(inventory)

CASES = [
    ("1.2", "1.9.3", True),
    ("1.2", "2.0.0", False),
    ("0.3", "0.3.9", True),
    ("0.3", "0.4.0", False),
    ("0.0.3", "0.0.4", False),
    ("^0", "0.9.0", True),
    ("~1.2.3", "1.2.9", True),
    ("~1.2.3", "1.3.0", False),
    ("=1.2", "1.2.7", True),
    ("1.*", "1.5.0", True),
    ("1.*", "2.0.0", False),
    (">1.2", "1.2.9", False),
    ("<=1.2", "1.2.9", True),
    ("5", "6.5.0", False),
    (">=1.2, <2", "1.4.0", True),
    (">=1.2, <2", "2.0.0", False),
    ("^1.0", "1.1.0-rc.1", False),
    ("1.0.0", "1.0.0-rc.1", False),
    ("1.0.0-rc.1", "1.0.0", True),
    (">=1.2.3-beta.2, <2", "1.2.3-beta.10", True),
    ("=1.2.3+build.7", "1.2.3", True),
    ("=1.2, >=1.2.3-beta.1", "1.2.3-beta.2", False),
    ("~1.2.3-beta.1", "1.2.3-beta.2", True),
    ("^0.0.3-rc.1", "0.0.3", True),
]


class CompatibleTest(unittest.TestCase):
    def test_matches_cargo(self):
        for requirement, version, expected in CASES:
            with self.subTest(requirement=requirement, version=version):
                self.assertEqual(inventory.compatible(requirement, version), expected)


if __name__ == "__main__":
    unittest.main()
