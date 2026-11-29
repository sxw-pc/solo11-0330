"""Physical write-back of a reconstructed slot, lost receipts, and shift handover.

The workbench and each storage-node control end are separate SQLite files.  They exchange only
whole files through a temp directory and never share a transaction.  A recovery decision alone
is therefore not a repair: the tests below require the node's own medium and its own numbered
delivery ledger before any work is allowed to be called complete.
"""
import json
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from chunkrepair import node as node_end
from chunkrepair.engine import apply
from chunkrepair.replay import audit
from chunkrepair.store import connect, initialize, row, snapshot
from chunkrepair.values import parse_json

FIXTURE = Path(__file__).resolve().parent.parent / "fixtures" / "demo.json"
SLOT_ONE = "89ad0ca9072cffa772a2a9286b34cd0631397c4da82423978a5deb326afb6907"
ARTIFACT = "486d2c6532f261f99802bdf65570002ec37a62a9b574a09c5f8900f255051292"
# The four real system fragments of fixtures/demo.json; slot 1 is the one to rebuild.
FRAGMENTS = ["736576", "656e21", "210000", "370b57"]


def report_row(database, query):
    record = row(database, query)
    return dict(record) if record else None


class Workbench:
    """One independent workbench database, opened and closed across simulated restarts."""

    def __init__(self, path, prefix):
        self.path = Path(path)
        self.prefix = prefix
        self.number = 0
        self.database = self.open()

    def open(self):
        database = connect(self.path)
        initialize(database)
        return database

    def close(self):
        self.database.close()

    def reopen(self):
        self.close()
        self.database = self.open()

    def load_demo(self):
        for command in json.loads(FIXTURE.read_text(encoding="utf-8")):
            apply(self.database, command)

    def run(self, action, **args):
        self.number += 1
        return apply(self.database, {"id": f"{self.prefix}-{self.number}", "action": action, "args": args})

    def ticket(self, ticket):
        record = row(self.database, "SELECT * FROM write_tickets WHERE ticket=?", ticket)
        return dict(record) if record else None

    def tickets(self):
        return snapshot(self.database, "write_tickets")

    def capture(self, name):
        return row(self.database, "SELECT * FROM inventory_captures WHERE capture=?", name)


class NodeEnd:
    """One node control end: its own control DB, durable medium and file exchange."""

    def __init__(self, base, *, node="node-1", slot=1, generation=1, digest=SLOT_ONE, media=None,
                 stripe="sample"):
        self.base = Path(base)
        self.base.mkdir(parents=True, exist_ok=True)
        self.root = self.base / "node"
        self.root.mkdir(exist_ok=True)
        self.exchange = self.base / "exchange"
        self.exchange.mkdir(exist_ok=True)
        self.stripe, self.slot, self.node = stripe, slot, node
        self.control_path = self.root / "control.sqlite"
        self.control = node_end.connect(self.control_path)
        node_end.initialize(self.control)
        node_end.register(self.control, stripe, generation, slot, node, digest)
        if media is not None:
            node_end.write_media(self.root, stripe, slot, bytes.fromhex(media))

    def reopen(self):
        self.control.close()
        self.control = node_end.connect(self.control_path)

    def declare(self, *, generation, digest=SLOT_ONE, node=None):
        node_end.register(self.control, self.stripe, generation, self.slot, node or self.node, digest)

    def serve(self):
        """Serve exactly the files currently on the exchange; returns how many were handled."""
        return node_end.load(self.root, self.exchange, self.control)

    def media(self):
        return node_end.read_media(self.root, self.stripe, self.slot)

    def writes(self):
        return node_end.write_count(self.control, self.stripe, self.slot)

    def lose_reply(self):
        for path in self.exchange.glob("response-*.json"):
            path.unlink()


class PhysicalScenario(TestCase):
    def setUp(self):
        self.temp = Path(self.enterContext(TemporaryDirectory()))
        self._workbenches = []
        self._nodes = []

    def tearDown(self):
        for workbench in self._workbenches:
            workbench.close()
        for end in self._nodes:
            end.control.close()

    def workbench(self, name="main"):
        bench = Workbench(self.temp / f"{name}.sqlite", name)
        bench.load_demo()
        self._workbenches.append(bench)
        return bench

    def node(self, name, **options):
        end = NodeEnd(self.temp / name, **options)
        self._nodes.append(end)
        return end

    # --- shared delivery verbs -------------------------------------------------------------

    def issue(self, bench, capture="recovered", node="node-1"):
        return bench.run("writeback.issue", capture=capture, node=node)

    def deliver(self, bench, ticket, end, nonce="delivery-1"):
        return bench.run("writeback.deliver", ticket=ticket, exchange=str(end.exchange), nonce=nonce)

    def acknowledge(self, bench, ticket, end, response=None):
        arguments = {"ticket": ticket, "exchange": str(end.exchange)}
        if response is not None:
            arguments["response"] = response
        return bench.run("writeback.acknowledge", **arguments)

    def observe(self, bench, index, sequence, generation=1, node=None, bytes_hex=None):
        payload = FRAGMENTS[index] if bytes_hex is None else bytes_hex
        return bench.run("fragment.observe", stripe="sample", generation=generation, index=index,
                         node=node or f"node-{index}", sequence=sequence, bytes_hex=payload)

    def hand_new_generation(self, bench, end, capture="newgen"):
        """The field gives the original node's path to a replacement manifest generation."""
        contract = dict(json.loads(FIXTURE.read_text(encoding="utf-8"))[0]["args"])
        contract["generation"] = 2
        self.assertEqual(bench.run("manifest.register", **contract)["status"], "manifest_registered")
        end.declare(generation=2)
        for index, value in enumerate(FRAGMENTS):
            bench.run("fragment.observe", stripe="sample", generation=2, index=index,
                      node=f"node-{index}", sequence=1, bytes_hex=value)
        pinned = bench.run("inventory.capture", capture=capture, stripe="sample", generation=2)
        self.assertEqual(pinned["trusted_slots"], 4)
        decision = bench.run("repair.attempt", capture=capture)
        self.assertEqual(decision["status"], "repair_verified")
        self.assertIsNone(decision["repaired_slot"])
        return pinned

    def assert_audit(self, bench):
        """Replay the workbench's own journal against a fresh database."""
        with closing(connect(bench.path)) as reopened:
            report = audit(reopened)
        self.assertTrue(report["verified"], report)

    def interrupted_pair(self):
        """Two workbenches with identical intent; only one node actually wrote these bytes."""
        experimental = self.workbench("experimental")
        control = self.workbench("control")
        exp_node = self.node("experimental-node", media="ffffff")
        ctl_node = self.node("control-node", media="ffffff")
        results = {}
        for name, bench, end in (("experimental", experimental, exp_node), ("control", control, ctl_node)):
            bench.run("writeback.counterparty", node="node-9", mutating=0, restorer=1)
            issued = self.issue(bench)
            self.assertEqual(issued["status"], "writeback_issued")
            sent = self.deliver(bench, issued["ticket"], end, nonce="lost-receipt")
            results[name] = {"bench": bench, "node": end, "ticket": issued["ticket"],
                             "delivery": sent["delivery"]}
        # Experimental: the node really writes, then its answer is lost before the workbench sees it.
        self.assertEqual(exp_node.serve(), 1)
        self.assertEqual(exp_node.media().hex(), "656e21")
        self.assertEqual(exp_node.writes(), 1)
        exp_node.lose_reply()
        # Control: the node never saw the request; normal maintenance copies the same bytes in.
        self.assertEqual(ctl_node.media().hex(), "ffffff")
        self.assertEqual(ctl_node.writes(), 0)
        node_end.write_media(ctl_node.root, "sample", 1, bytes.fromhex("656e21"))
        self.assertEqual(ctl_node.writes(), 0)
        for part in results.values():
            part["bench"].reopen()
            part["node"].reopen()
        return results

    def intent(self, bench, ticket):
        record = bench.ticket(ticket)
        return {key: record[key] for key in ("state", "delivery", "delivery_node", "slot", "node",
                                             "expected_bytes_hex", "expected_digest")}


class PhysicalWritebackTests(PhysicalScenario):
    def test_recovered_slot_is_really_written_and_resend_adds_no_write(self):
        bench = self.workbench()
        end = self.node("storage", media="ffffff")
        self.assertEqual(end.media().hex(), "ffffff")

        decision = bench.run("repair.attempt", capture="recovered")
        self.assertEqual(decision["status"], "repair_verified")
        self.assertEqual(decision["repaired_slot"], 1)

        issued = self.issue(bench)
        self.assertEqual(issued["status"], "writeback_issued")
        self.assertEqual(issued["slot"], 1)
        ticket = issued["ticket"]
        # Issuing a ticket says nothing about the medium.
        self.assertEqual(end.media().hex(), "ffffff")
        self.assertEqual(end.writes(), 0)
        self.assertEqual(bench.ticket(ticket)["state"], "delivering")

        sent = self.deliver(bench, ticket, end)
        self.assertEqual(sent["status"], "writeback_in_flight")
        self.assertEqual(end.serve(), 1)
        self.assertEqual(end.media().hex(), "656e21")
        self.assertEqual(end.writes(), 1)
        # A request in flight is still not a completed write on the workbench side.
        self.assertEqual(bench.ticket(ticket)["state"], "delivering")

        # Present the same work again: the node replays its ledger, no second physical write.
        again = self.deliver(bench, ticket, end)
        self.assertEqual(again["delivery"], sent["delivery"])
        self.assertEqual(end.serve(), 1)
        self.assertEqual(end.writes(), 1)
        self.assertEqual(end.media().hex(), "656e21")

        receipt = self.acknowledge(bench, ticket, end)
        self.assertEqual(receipt["status"], "writeback_delivered")
        self.assertEqual(receipt["provenance"], "proven")
        self.assertTrue(receipt["evidence"])
        self.assertEqual(bench.ticket(ticket)["state"], "delivered")

        # Ordinary observation of the medium, a fresh capture, and normal reconstruction verify it.
        self.assertEqual(self.observe(bench, 1, 2, bytes_hex=end.media().hex())["status"],
                         "observation_recorded")
        intact = bench.run("inventory.capture", capture="intact", stripe="sample", generation=1)
        self.assertEqual(intact["trusted_slots"], 4)
        verified = bench.run("repair.attempt", capture="intact")
        self.assertEqual(verified["status"], "repair_verified")
        self.assertIsNone(verified["repaired_slot"])
        self.assertEqual(bytes.fromhex(verified["bytes_hex"]), b"seven!!")
        self.assertEqual(verified["artifact_digest"], ARTIFACT)

        # Re-presenting the same work, even numbered anew, adds no physical write.
        self.assertEqual(self.issue(bench)["status"], "writeback_already_issued")
        fresh_number = self.deliver(bench, ticket, end, nonce="delivery-2")
        self.assertEqual(fresh_number["status"], "writeback_already_delivered")
        self.assertEqual(end.serve(), 1)  # only the untouched request file remains on the exchange
        self.assertEqual(end.writes(), 1)
        self.assertEqual(end.media().hex(), "656e21")

        # A capture that needed nothing rebuilt can never produce a write-back ticket.
        refusal = self.issue(bench, capture="intact")
        self.assertEqual(refusal["status"], "writeback_capture_needs_no_repair")
        self.assertEqual(end.writes(), 1)

        self.assert_audit(bench)

    def test_equal_bytes_do_not_prove_this_work_wrote_them(self):
        pair = self.interrupted_pair()
        experimental, control = pair["experimental"], pair["control"]

        # Same in-flight intent and same current medium on both sides.
        self.assertEqual(self.intent(experimental["bench"], experimental["ticket"]),
                         self.intent(control["bench"], control["ticket"]))
        self.assertEqual(experimental["node"].media(), control["node"].media())
        self.assertEqual(experimental["node"].media().hex(), "656e21")
        # Yet only one of them has a numbered write recorded by its node.
        self.assertEqual(experimental["node"].writes(), 1)
        self.assertEqual(control["node"].writes(), 0)

        # Experimental: the node's durable evidence is replayed; the work becomes provable.
        resent = self.deliver(experimental["bench"], experimental["ticket"], experimental["node"],
                              nonce="lost-receipt")
        self.assertEqual(resent["delivery"], experimental["delivery"])
        experimental["node"].serve()
        proven = self.acknowledge(experimental["bench"], experimental["ticket"], experimental["node"])
        self.assertEqual(proven["status"], "writeback_delivered")
        self.assertEqual(proven["provenance"], "proven")
        self.assertEqual(experimental["node"].writes(), 1)

        # Control: the node reports that the bytes were already equal and wrote nothing.  The
        # workbench must not promote physical equality into proof of its own past action.
        self.deliver(control["bench"], control["ticket"], control["node"], nonce="lost-receipt")
        self.assertEqual(control["node"].serve(), 1)
        unproven = self.acknowledge(control["bench"], control["ticket"], control["node"])
        self.assertEqual(unproven["status"], "writeback_unproven")
        self.assertEqual(unproven["reason"], "already_equal")
        record = control["bench"].ticket(control["ticket"])
        self.assertEqual(record["state"], "uncertain")
        self.assertEqual(record["message"], "bytes_equal_without_write")
        self.assertIsNone(record["evidence"])
        self.assertEqual(control["node"].writes(), 0)
        # Both workbenches replayed from scratch reproduce their own projections.
        self.assert_audit(experimental["bench"])
        self.assert_audit(control["bench"])

    def test_replacement_generation_never_reopens_the_original_node(self):
        pair = self.interrupted_pair()
        experimental, control = pair["experimental"], pair["control"]
        # The replacement generation is assigned to the original node's path on both sides.
        for part, name in ((experimental, "experimental"), (control, "control")):
            pinned = self.hand_new_generation(part["bench"], part["node"])
            self.assertEqual(part["node"].media().hex(), "656e21")
            self.assertEqual(pinned["trusted_slots"], 4)
            self.assertEqual(part["bench"].capture("newgen")["generation"], 2)

        # Proven history: the node's own evidence lets the old work close as history.
        self.deliver(experimental["bench"], experimental["ticket"], experimental["node"],
                     nonce="lost-receipt")
        experimental["node"].serve()
        self.assertEqual(self.acknowledge(experimental["bench"], experimental["ticket"],
                                          experimental["node"])["provenance"], "proven")
        closed = experimental["bench"].run("writeback.replacement", ticket=experimental["ticket"],
                                           capture="newgen")
        self.assertEqual(closed["status"], "writeback_history_complete")
        self.assertEqual(closed["provenance"], "proven")
        self.assertEqual(experimental["node"].writes(), 1)
        self.assertEqual(experimental["node"].media().hex(), "656e21")

        # Unproven history: the original node is superseded and must not be written again.
        self.deliver(control["bench"], control["ticket"], control["node"], nonce="lost-receipt")
        self.assertEqual(control["node"].serve(), 1)
        self.assertEqual(self.acknowledge(control["bench"], control["ticket"], control["node"])["status"],
                         "writeback_unproven")
        self.assertEqual(control["node"].writes(), 0)
        dispatched = control["bench"].run("writeback.dispatch", ticket=control["ticket"],
                                          reason="new_generation_without_old_evidence",
                                          node="node-9", fingerprint=control["bench"].capture("newgen")["fingerprint"])
        self.assertEqual(dispatched["status"], "writeback_dispatched")
        self.assertEqual(dispatched["prior"], "uncertain")

        spare = self.node("spare", node="node-9", slot=1, generation=1, digest=SLOT_ONE)
        self.deliver(control["bench"], control["ticket"], spare, nonce="spare-1")
        self.assertEqual(spare.serve(), 1)
        self.assertEqual(spare.media().hex(), "656e21")
        self.assertEqual(spare.writes(), 1)
        delivered = self.acknowledge(control["bench"], control["ticket"], spare)
        self.assertEqual(delivered["status"], "writeback_delivered")
        self.assertEqual(delivered["node"], "node-9")

        # Re-read the spare's own medium through the node, not through the workbench's claim.
        asked = control["bench"].run("writeback.verify", ticket=control["ticket"],
                                     exchange=str(spare.exchange), nonce="verify-1")
        spare.serve()
        checked = control["bench"].run("writeback.verified", ticket=control["ticket"],
                                       exchange=str(spare.exchange), probe=asked["probe"])
        self.assertEqual(checked["status"], "writeback_medium_verified")
        self.assertEqual(checked["digest"], SLOT_ONE)
        self.assertEqual(checked["writes"], 1)

        # Previous history, replacement generation, and the spare write stay separately checkable.
        prior = parse_json(control["bench"].ticket(control["ticket"])["prior"])
        self.assertEqual(prior["prior_provenance"], "uncertain")
        self.assertEqual(prior["original_node"], "node-1")
        self.assertEqual(prior["restorer"], "node-9")
        # The original node was never written again, and still holds the new generation's bytes.
        self.assertEqual(control["node"].writes(), 0)
        self.assertEqual(control["node"].media().hex(), "656e21")
        newgen = control["bench"].capture("newgen")
        self.assertEqual(newgen["generation"], 2)
        self.assertEqual(newgen["trusted_slots"], 4)
        slot_one = report_row(control["bench"].database, "SELECT finding, bytes_hex FROM capture_findings "
                                                          "WHERE capture='newgen' AND slot=1")
        self.assertEqual(slot_one["finding"], "trusted")
        self.assertEqual(slot_one["bytes_hex"], "656e21")
        self.assertEqual(spare.media().hex(), "656e21")
        self.assertEqual(spare.writes(), 1)

        # The spare took this shift's single write; a second repair cannot borrow it.
        control["bench"].run("fragment.observe", stripe="sample", generation=2, index=0,
                             node="node-0", sequence=2, bytes_hex=None)
        second = control["bench"].run("inventory.capture", capture="second-work", stripe="sample",
                                      generation=2)
        self.assertEqual(second["trusted_slots"], 3)
        second_decision = control["bench"].run("repair.attempt", capture="second-work")
        self.assertEqual(second_decision["repaired_slot"], 0)
        second_ticket = self.issue(control["bench"], capture="second-work", node="node-0")
        self.assertEqual(second_ticket["status"], "writeback_issued")
        borrowed = control["bench"].run("writeback.reserve", ticket=second_ticket["ticket"], node="node-9")
        self.assertEqual(borrowed["status"], "writeback_spare_exhausted")
        self.assertEqual(spare.writes(), 1)
        self.assert_audit(experimental["bench"])
        self.assert_audit(control["bench"])

    def test_resume_after_spare_wrote_keeps_history_and_never_rewrites(self):
        pair = self.interrupted_pair()
        control = pair["control"]
        bench, original = control["bench"], control["node"]
        self.hand_new_generation(bench, original)
        self.deliver(bench, control["ticket"], original, nonce="lost-receipt")
        original.serve()
        self.assertEqual(self.acknowledge(bench, control["ticket"], original)["status"], "writeback_unproven")
        self.assertEqual(bench.run("writeback.dispatch", ticket=control["ticket"],
                                   reason="new_generation_without_old_evidence", node="node-9",
                                   fingerprint=bench.capture("newgen")["fingerprint"])["status"],
                         "writeback_dispatched")

        spare = self.node("spare", node="node-9", slot=1, generation=1, digest=SLOT_ONE)
        self.deliver(bench, control["ticket"], spare, nonce="spare-1")
        self.assertEqual(spare.serve(), 1)
        self.assertEqual(spare.writes(), 1)
        # The spare really wrote, then its receipt is lost and both databases are reopened.
        spare.lose_reply()
        bench.reopen()
        spare.reopen()
        self.assertEqual(spare.writes(), 1)
        record = bench.ticket(control["ticket"])
        self.assertEqual(record["state"], "uncertain")
        self.assertEqual(record["delivery_node"], "node-9")
        history = (record["state"], record["delivery"], record["receipt"], record["evidence"])

        # Old request re-presented to the superseded origin node: no write, no state change.
        original.serve()
        self.assertEqual(original.writes(), 0)
        self.assertEqual(original.media().hex(), "656e21")
        self.assertEqual(self.acknowledge(bench, control["ticket"], original)["status"],
                         "writeback_unexpected_delivery")
        self.assertEqual((bench.ticket(control["ticket"])["state"],
                          bench.ticket(control["ticket"])["delivery"],
                          bench.ticket(control["ticket"])["receipt"],
                          bench.ticket(control["ticket"])["evidence"]), history)

        # Old spare request re-presented: the node replays its ledger, then the work completes.
        resent = self.deliver(bench, control["ticket"], spare, nonce="spare-1")
        self.assertEqual(resent["delivery"], record["delivery"])
        self.assertEqual(spare.serve(), 1)
        self.assertEqual(spare.writes(), 1)
        resumed = self.acknowledge(bench, control["ticket"], spare)
        self.assertEqual(resumed["status"], "writeback_delivered")
        self.assertEqual(resumed["provenance"], "proven")

        # A replayed old receipt for the origin node cannot rewind the completed delivery.
        stale = self.acknowledge(bench, control["ticket"], original)
        self.assertEqual(stale["status"], "writeback_unexpected_delivery")
        self.assertEqual(bench.ticket(control["ticket"])["state"], "delivered")
        self.assertEqual(bench.ticket(control["ticket"])["receipt"], resumed["receipt"])
        self.assertEqual(original.writes(), 0)

        asked = bench.run("writeback.verify", ticket=control["ticket"], exchange=str(spare.exchange),
                          nonce="verify-after-resume")
        spare.serve()
        checked = bench.run("writeback.verified", ticket=control["ticket"],
                            exchange=str(spare.exchange), probe=asked["probe"])
        self.assertEqual(checked["writes"], 1)
        self.assertEqual(spare.writes(), 1)
        self.assert_audit(bench)
