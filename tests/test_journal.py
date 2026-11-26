from contextlib import closing
import json
from pathlib import Path
import subprocess
import sys

from chunkrepair.engine import apply
from chunkrepair.replay import audit
from chunkrepair.store import connect, transaction
from chunkrepair.values import Rejected
from tests.support import Scenario


class JournalTests(Scenario):
    def cli(self, *arguments, expected_status=0):
        result = subprocess.run([sys.executable, "-B", "-m", "chunkrepair", "--db", str(self.path), *arguments],
                                encoding="utf-8", capture_output=True, timeout=20, check=False)
        self.assertEqual(result.returncode, expected_status, result.stderr or result.stdout)
        return json.loads(result.stdout)

    def test_repeat_demo_after_restart_keeps_receipts_and_materialized_state(self):
        first = self.cli("demo")
        view = self.cli("snapshot", "published_artifacts")
        self.assertTrue(view)
        self.assertEqual(self.cli("demo"), first)
        self.assertEqual(self.cli("snapshot", "published_artifacts"), view)
        self.assertEqual(self.cli("audit"), {"verified": True, "commands": len(first), "differences": []})

    def test_cli_detects_removed_business_projection(self):
        self.cli("demo")
        with transaction(self.database, write=True):
            self.database.execute("DELETE FROM published_artifacts")
        differences = self.cli("audit", expected_status=1)["differences"]
        self.assertEqual(differences, [{"kind": "business_projection", "table": "published_artifacts"}])
        self.assertEqual(self.cli("snapshot", "published_artifacts"), [])

    def test_cli_detects_deleted_last_command_even_if_no_projection_changes(self):
        self.cli("demo")
        self.assert_status("unknown_action", "invalid")
        with transaction(self.database, write=True):
            self.database.execute("DELETE FROM command_journal WHERE seq=(SELECT max(seq) FROM command_journal)")
        differences = self.cli("audit", expected_status=1)["differences"]
        self.assertEqual(differences, [{"kind": "original_input_head"}])

    def test_cli_detects_replaced_outcome_without_trusting_archived_values(self):
        self.cli("demo")
        with transaction(self.database, write=True):
            self.database.execute("UPDATE command_journal SET outcome='{}' WHERE seq=1")
        differences = self.cli("audit", expected_status=1)["differences"]
        self.assertEqual(differences, [{"kind": "archived_outcome", "seq": 1}])

    def test_altered_raw_input_fails_chain_even_when_outcome_same(self):
        self.assert_status("unknown_action", "never", value="before")
        with transaction(self.database, write=True):
            self.database.execute("UPDATE command_journal SET raw_input=replace(raw_input,'before','after')")
        with closing(connect(self.path)) as reopened:
            self.assertEqual(audit(reopened)["differences"], [{"kind": "original_input_chain", "seq": 1}])

    def test_command_identity_rejects_ambiguous_retry(self):
        command = {"id": "stable", "action": "unsupported", "args": {"label": 1, "source": 2}}
        first = apply(self.database, command)
        retried = {"args": {"source": 2, "label": 1}, "action": "unsupported", "id": "stable"}
        self.assertEqual(apply(self.database, retried), first)
        retried["args"]["label"] = 4
        with self.assertRaises(Rejected) as error:
            apply(self.database, retried)
        self.assertEqual(error.exception.result["status"], "command_id_conflict")
        self.assertEqual(audit(self.database)["commands"], 1)

    def test_invalid_batch_envelope_supplies_no_partial_command(self):
        fixture = self.path.with_name("malformed.json")
        fixture.write_text('[{"id":"valid","action":"unknown","args":{}},{"action":"unknown"}]', encoding="utf-8")
        self.assertEqual(self.cli("apply", str(fixture), expected_status=2)["status"], "invalid_fields")
        self.assertEqual(self.cli("audit")["commands"], 0)

    def test_snapshot_rejects_non_business_names_and_sql_text(self):
        for selection in ("command_journal", "journal_head", "x;DROP TABLE sentinel"):
            with self.subTest(selection=selection):
                self.assertEqual(self.cli("snapshot", selection, expected_status=2)["status"], "command_error")
