"""Verify audit exceptions cannot conceal an active vulnerable dependency."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
FAKE_CARGO = r'''#!/usr/bin/env python3
import json, os, sys
with open(os.environ['AUDIT_TEST_LOG'], 'a') as log:
    log.write(json.dumps(sys.argv[1:]) + '\n')
if sys.argv[1] == 'tree':
    print(os.environ.get('AUDIT_TEST_TREE', 'sqlx-postgres v0.9.0'))
    sys.exit(int(os.environ.get('AUDIT_TEST_TREE_STATUS', '0')))
sys.exit(int(os.environ.get('AUDIT_TEST_STATUS', '0')))
'''


class CargoAuditGuards(unittest.TestCase):
    def run_audit(self, lock='', **settings):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cargo = root / 'cargo'
            cargo.write_text(FAKE_CARGO)
            cargo.chmod(0o755)
            (root / 'Cargo.lock').write_text(lock)
            log = root / 'calls.jsonl'
            env = dict(os.environ, PATH=str(root) + os.pathsep + os.environ['PATH'],
                       AUDIT_TEST_LOG=str(log), **settings)
            result = subprocess.run(['bash', str(ROOT / 'scripts/cargo-audit.sh')],
                                    cwd=root, env=env, capture_output=True, text=True)
            calls = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
            return result, calls

    def test_cargo_audit_runs_without_advisory_exceptions(self):
        result, calls = self.run_audit()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls, [['audit']])

    def test_audit_failures_propagate(self):
        result, calls = self.run_audit(AUDIT_TEST_STATUS='9')
        self.assertEqual(result.returncode, 9)
        self.assertEqual(calls, [['audit']])

    def test_rsa_reintroduction_blocks_audit(self):
        result, calls = self.run_audit(lock='[[package]]\nname = "rsa"\n')
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(calls, [])


if __name__ == '__main__':
    unittest.main()
