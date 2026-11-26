"""Utilities for cross-process and persistent SQLite tests."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from contextlib import closing

from connection_reuse.store import audit, connect, initialize, snapshot, submit


class Workbench(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.workdir = Path(directory.name)
        self.database = self.workdir / "case.sqlite"
        self.sequence = 0
        with closing(connect(self.database)) as connection:
            initialize(connection)

    def apply(self, command, request=None, **inputs):
        self.sequence += 1
        with closing(connect(self.database)) as connection:
            return submit(connection, request or f"req-{self.sequence}", command, inputs)

    def decide(self, expected, command, **inputs):
        result = self.apply(command, **inputs)
        self.assertEqual(result["decision"], expected, result)
        return result

    def cli(self, *args, database=None, code=0):
        command = [sys.executable, "-B", "-m", "connection_reuse", "--db", str(database or self.database), *args]
        result = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", check=False)
        self.assertEqual(result.returncode, code, (command, result.stdout, result.stderr))
        return json.loads(result.stdout)

    def state(self):
        with closing(connect(self.database, existing=True)) as connection:
            return snapshot(connection)

    def copy(self, name, change, parameters=()):
        target = self.workdir / name
        with closing(sqlite3.connect(self.database)) as original, closing(sqlite3.connect(target)) as copy:
            original.backup(copy)
            with copy:
                copy.execute(change, parameters)
        return target

    def assert_replay(self):
        before = self.state()
        report = self.cli("audit")
        self.assertTrue(report["verified"], report)
        self.assertEqual(report["commands"], self.sequence)
        self.assertEqual(report["differences"], [])
        self.assertEqual(self.state(), before)

    def assert_tamper(self, filename, sql, kind):
        target = self.copy(filename, sql)
        report = self.cli("audit", database=target, code=1)
        self.assertFalse(report["verified"])
        self.assertIn(kind, [item["kind"] for item in report["differences"]], report)
        self.assertTrue(audit(self.database)["verified"])
