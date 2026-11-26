from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from chunkrepair.engine import apply
from chunkrepair.replay import audit
from chunkrepair.store import connect, initialize, snapshot


class Scenario(TestCase):
    def setUp(self):
        temp = self.enterContext(TemporaryDirectory())
        self.path = Path(temp) / "original.sqlite"
        self.database = self.enterContext(closing(connect(self.path)))
        initialize(self.database)
        self.number = 0

    def run_action(self, action, **args):
        self.number += 1
        return apply(self.database, {"id": f"step-{self.number}", "action": action, "args": args})

    def projection(self, name):
        return snapshot(self.database, name)

    def replay_ok(self):
        with closing(connect(self.path)) as reopened:
            self.assertEqual(audit(reopened), {"verified": True, "commands": self.number, "differences": []})

    def assert_status(self, wanted, action, **args):
        output = self.run_action(action, **args)
        self.assertEqual(output["status"], wanted, output)
        return output
