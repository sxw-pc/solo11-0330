"""Physical writeback drills over real files with two independent SQLite books.

The workbench and the node controller each own a database, never share a
transaction and only exchange sealed JSON files through mailbox directories.
Assertions always come back to the bytes really sitting on node media, to
ordinary observations pinned in fresh captures, and to controller-held
execution evidence — never to a workbench-only declaration.

Drills:
  1. a recovered capture drives one real write, proven by a normal report and
     a fresh capture; redelivery is physically idempotent; a complete capture
     produces no writeback order;
  2. a lost-receipt pair with identical in-flight intent and identical media
     bytes: controller-held evidence distinguishes a historical write from an
     ordinary maintenance write that merely left the same value;
  3. the original node path is handed to a new manifest generation; the old
     work never writes that node again, and the single spare node carries at
     most one order this shift;
  4. after a second disconnect both books are reopened; old requests are
     redelivered without reviving history or double-writing the spare.
"""
import hmac
import json
import secrets
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from chunkrepair.coding import encode
from chunkrepair.engine import FileMailbox, load_fixture, reopen, seal
from chunkrepair.inventory import NodeController
from chunkrepair.repair import WritebackBoard
from chunkrepair.store import connect, initialize
from chunkrepair.values import Rejected, canonical, digest

FIXTURE = Path(__file__).resolve().parent.parent / "fixtures" / "demo.json"
STRIPE = "sample"
SLOT = 1
TARGET_HEX = "656e21"
STALE_HEX = "ffffff"
SPARE_NODE = "node-spare"
SHIFT = "shift-1"


def assert_rejected(test_case, code, callable_, *args, **kwargs):
    with test_case.assertRaises(Rejected) as caught:
        callable_(*args, **kwargs)
    test_case.assertEqual(caught.exception.result["status"], code, caught.exception.result)
    return caught.exception.result


class TestWorld:
    """One workbench book + one controller book glued only by file mailboxes."""

    def __init__(self, root, name):
        self.root = Path(root) / name
        self.root.mkdir(parents=True)
        self.bench_db_path = self.root / "workbench.sqlite"
        self.node_db_path = self.root / "node-controller.sqlite"
        self.media = self.root / "media"
        self.bench_box = FileMailbox(self.root / "bench-mailbox")
        self.node_box = FileMailbox(self.root / "node-mailbox")
        self.secret = secrets.token_bytes(32)
        self.bench_db = connect(self.bench_db_path)
        initialize(self.bench_db)
        self.node_db = connect(self.node_db_path)
        self.controller = NodeController(self.node_db, self.media, self.node_box, self.secret, SHIFT)
        self.board = WritebackBoard(self.bench_db, self.bench_box, self.secret)
        self.target_path = f"{STRIPE}/gen1/slot-{SLOT}.bin"
        self.spare_path = f"{STRIPE}/gen1/slot-{SLOT}-spare.bin"
        self._cmd = 100
        self.seed_node_media()

    @classmethod
    def reopen_world(cls, previous):
        """Re-attach to the same files with two brand-new SQLite connections."""
        world = cls.__new__(cls)
        world.root = previous.root
        world.bench_db_path = previous.bench_db_path
        world.node_db_path = previous.node_db_path
        world.media = previous.media
        world.bench_box = FileMailbox(previous.root / "bench-mailbox")
        world.node_box = FileMailbox(previous.root / "node-mailbox")
        world.secret = previous.secret
        world.bench_db = reopen(world.bench_db_path)
        world.node_db = reopen(world.node_db_path)
        world.controller = NodeController(world.node_db, world.media, world.node_box,
                                          world.secret, SHIFT)
        world.board = WritebackBoard(world.bench_db, world.bench_box, world.secret)
        world.target_path = previous.target_path
        world.spare_path = previous.spare_path
        world._cmd = previous._cmd
        return world

    def close(self):
        self.bench_db.close()
        self.node_db.close()

    # --- fixture and ordinary maintenance channels ----------------------
    def load_demo(self):
        return load_fixture(self.bench_db, FIXTURE)

    def seed_node_media(self):
        """The controller currently holds the stale temp fragment on slot 1."""
        for index, payload in ((0, "736576"), (1, STALE_HEX), (2, "210000"), (3, "370b57")):
            self.controller.seed_media(f"node-{index}", f"{STRIPE}/gen1/slot-{index}.bin",
                                       bytes.fromhex(payload))

    def command(self, action, **args):
        self._cmd += 1
        from chunkrepair.engine import apply
        return apply(self.bench_db, {"id": f"drill-{self._cmd}", "action": action, "args": args})

    def observe(self, index, bytes_hex, sequence, node=None, generation=1, stripe=STRIPE):
        return self.command("fragment.observe", stripe=stripe, generation=generation, index=index,
                            node=node or f"node-{index}", sequence=sequence, bytes_hex=bytes_hex)

    def capture(self, name, generation=1, stripe=STRIPE):
        return self.command("inventory.capture", capture=name, stripe=stripe, generation=generation)

    def repair(self, capture):
        return self.command("repair.attempt", capture=capture)

    # --- the physical file legs of every exchange -----------------------
    def deliver_orders(self, *names):
        for name in names:
            self.bench_box.deliver(name)

    def deliver_receipts(self, *names):
        for name in names:
            self.node_box.deliver(name)

    def send_claim(self, order_id="wb-1"):
        nonce = self.board.open_evidence_claim(order_id)
        self.deliver_orders(f"claim-{order_id}-{nonce}")
        self.controller.pump_claims()
        self.deliver_receipts(f"claim-reply-{order_id}-{nonce}")
        return self.board.ingest_claim_replies()

    def send_order_and_execute(self, order_id, attempt):
        self.deliver_orders(f"order-{order_id}-{attempt}")
        return self.controller.pump_orders()

    # --- shorthands ------------------------------------------------------
    def node1_state(self):
        return self.controller.media_state("node-1", self.target_path)

    def node1_writes(self):
        return self.controller.write_count("node-1", self.target_path)

    def physical_hex(self, node, media_path):
        return self.controller.media_state(node, media_path)["bytes_hex"]

    def order(self, order_id="wb-1"):
        records = {row["order_id"]: row for row in self.board.orders()}
        return records[order_id]


class PhysicalWritebackTests(TestCase):
    def setUp(self):
        self.temp = self.enterContext(TemporaryDirectory())

    def test_recovered_capture_writes_real_bytes_and_redelivery_is_idempotent(self):
        world = TestWorld(self.temp, "drill-1")
        self.addCleanup(world.close)
        world.load_demo()
        # The controller's media still carries the stale temp fragment.
        self.assertEqual(world.physical_hex("node-1", world.target_path), STALE_HEX)

        order = world.board.issue_writeback("recovered", "wb-1")
        self.assertEqual((order["status"], order["historical"]), ("in_flight", "none"))
        self.assertEqual(order["target_node"], "node-1")
        self.assertEqual(order["bytes_hex"], TARGET_HEX)
        self.assertEqual(world.node1_writes(), 1)  # only the seeded content so far

        # File crosses to the controller and is really executed.
        receipts = world.send_order_and_execute("wb-1", 1)
        self.assertEqual([item["executed"] for item in receipts], [True])
        self.assertEqual(world.physical_hex("node-1", world.target_path), TARGET_HEX)
        self.assertEqual(world.node1_writes(), 2)
        evidence_after_first = world.controller.execution("wb-1")["evidence_id"]

        # A receipt alone can never close the work; the bench needs real proof.
        world.deliver_receipts("receipt-wb-1-1")
        handled = world.board.ingest_receipts()
        self.assertEqual(handled[0]["result"], "receipt_recorded_physical_verification_required")
        self.assertEqual(world.order()["status"], "in_flight")

        # Ordinary report from node-1 and a brand-new capture prove the bytes.
        world.observe(SLOT, TARGET_HEX, sequence=2)
        fresh = world.capture("post-writeback")
        self.assertEqual(fresh["trusted_slots"], 4)
        self.assertEqual(fresh["faults"], [])
        closed = world.board.confirm_delivery("post-writeback", order_id="wb-1")
        self.assertEqual(closed["status"], "delivered")
        self.assertEqual(closed["evidence_id"], evidence_after_first)

        # Redeliver the exact same work: no second physical write, same evidence.
        attempt = world.board.redeliver("wb-1")
        self.assertEqual(attempt, 2)
        again = world.send_order_and_execute("wb-1", attempt)
        self.assertEqual(again[0]["executed"], False)
        self.assertEqual(again[0]["evidence_id"], evidence_after_first)
        self.assertEqual(world.node1_writes(), 2)
        self.assertEqual(world.physical_hex("node-1", world.target_path), TARGET_HEX)

        # The duplicate receipt must not create a new lifecycle result.
        world.deliver_receipts(f"receipt-wb-1-{attempt}")
        duplicate = world.board.ingest_receipts()
        self.assertEqual(duplicate[0]["result"], "duplicate_receipt_ignored")
        self.assertEqual(world.order()["status"], "delivered")

        # A capture that needed no rebuild cannot raise a writeback order.
        world.repair("post-writeback")
        assert_rejected(self, "writeback_not_needed",
                        world.board.issue_writeback, "post-writeback", "wb-healthy")
        self.assertEqual([row["order_id"] for row in world.board.orders()], ["wb-1"])
        self.assertEqual(world.node1_writes(), 2)

    def test_tampered_or_mismatched_receipt_can_not_close_anything(self):
        world = TestWorld(self.temp, "drill-1b")
        self.addCleanup(world.close)
        world.load_demo()
        world.board.issue_writeback("recovered", "wb-1")
        world.send_order_and_execute("wb-1", 1)

        # A receipt sealed without the shared secret is refused at the boundary.
        forged = {"kind": "writeback_receipt", "order_id": "wb-1", "node": "node-1",
                  "media_path": world.target_path, "digest": digest(bytes.fromhex(TARGET_HEX)),
                  "attempt": 1, "admitted": True, "executed": True,
                  "evidence_id": "made-up", "write_seq": 9}
        (world.node_box.incoming / "receipt-forged.json").write_text(
            canonical(seal(forged, b"wrong-secret")), encoding="utf-8")
        assert_rejected(self, "seal_verification_failed", world.board.ingest_receipts)
        self.assertEqual(world.order()["status"], "in_flight")
        self.assertIsNone(world.order()["evidence_id"])

        # A valid seal over a body whose digest no longer matches is rejected.
        honest = json.loads((world.node_box.archive / "receipt-wb-1-1.json").read_text())
        honest["body"]["digest"] = digest(b"other")
        token = hmac.new(world.secret, canonical(honest["body"]).encode("ascii"), sha256).hexdigest()
        (world.node_box.incoming / "receipt-rewritten.json").write_text(
            canonical({"body": honest["body"], "seal": token}), encoding="utf-8")
        assert_rejected(self, "receipt_digest_mismatch", world.board.ingest_receipts)
        self.assertEqual(world.order()["status"], "in_flight")


class LostReceiptTests(TestCase):
    def setUp(self):
        self.temp = self.enterContext(TemporaryDirectory())

    def _disconnected_world(self, name, write_before_disconnect):
        world = TestWorld(self.temp, name)
        world.load_demo()
        world.board.issue_writeback("recovered", "wb-1")
        if write_before_disconnect:
            # Case A: node writes, then the receipt leg is lost.
            world.send_order_and_execute("wb-1", 1)
            world.bench_box.held("order-wb-1-1")  # the workbench's own copy stays unsent
            self.assertEqual(world.node1_writes(), 2)
        else:
            # Case B: disconnect happens before the node ever executes.
            world.bench_box.held("order-wb-1-1")
            self.assertEqual(world.node1_writes(), 1)
            # Normal maintenance later lands exactly the same bytes, with no
            # order linkage at all.
            world.controller.maintenance_write("node-1", world.target_path,
                                               bytes.fromhex(TARGET_HEX), "routine-maintenance")
            self.assertEqual(world.node1_writes(), 2)
        return world

    def test_evidence_recovers_history_but_equal_bytes_alone_can_not_claim_it(self):
        written = self._disconnected_world("case-A-written", True)
        control = self._disconnected_world("case-B-before-write", False)
        self.addCleanup(written.close)
        self.addCleanup(control.close)

        # The two benches carry identical in-flight intent and identical media.
        for world in (written, control):
            order = world.order()
            self.assertEqual((order["status"], order["historical"], order["evidence_id"]),
                             ("in_flight", "none", None))
            self.assertEqual(order["bytes_hex"], TARGET_HEX)
            self.assertEqual(world.node1_state()["bytes_hex"], TARGET_HEX)
            self.assertEqual(world.node1_writes(), 2)

        # Both benches run the exact same lost-receipt handshake.
        replies_a = written.send_claim()
        replies_b = control.send_claim()
        self.assertTrue(replies_a[0]["found"])
        self.assertFalse(replies_b[0]["found"])

        # Case A: durable controller evidence proves the historical write.
        evidence = written.controller.execution("wb-1")
        historical = written.board.close_historical("wb-1")
        self.assertEqual(historical["status"], "historical_completed")
        self.assertEqual(historical["historical"], "proven")
        self.assertEqual(historical["evidence_id"], evidence["evidence_id"])
        self.assertEqual(written.node1_writes(), 2)  # no new write to settle it

        # Case B: the node never executed this order; equal bytes from ordinary
        # maintenance can not be claimed as this work's historical action.
        self.assertIsNone(control.controller.execution("wb-1"))
        assert_rejected(self, "historical_completion_unproven",
                        control.board.close_historical, "wb-1")
        self.assertEqual(control.order()["status"], "in_flight")

        # A genuine new delivery is mandatory; it executes once and is proven
        # through an ordinary report and a fresh capture like any normal work.
        control.bench_box.restore_held("order-wb-1-1")
        attempt = control.board.redeliver("wb-1")
        receipts = control.send_order_and_execute("wb-1", attempt)
        self.assertEqual(receipts[0]["executed"], True)
        self.assertEqual(control.node1_writes(), 3)
        self.assertEqual(len(control.controller.executions()), 1)
        control.deliver_receipts(f"receipt-wb-1-{attempt}")
        control.board.ingest_receipts()
        control.observe(SLOT, TARGET_HEX, sequence=2)
        control.capture("post-redelivery")
        settled = control.board.confirm_delivery("post-redelivery", order_id="wb-1",
                                                 historical="unknown")
        self.assertEqual(settled["status"], "delivered")
        self.assertEqual(settled["historical"], "unknown")
        self.assertEqual(control.controller.maintenance_log()[0]["reason"], "routine-maintenance")


class GenerationHandoverTests(TestCase):
    def setUp(self):
        self.temp = self.enterContext(TemporaryDirectory())

    def _handover_world(self, name, proven):
        world = TestWorld(self.temp, name)
        world.load_demo()
        world.board.issue_writeback("recovered", "wb-1")
        if proven:
            world.send_order_and_execute("wb-1", 1)
        else:
            world.bench_box.held("order-wb-1-1")
            world.controller.maintenance_write("node-1", world.target_path,
                                               bytes.fromhex(TARGET_HEX), "routine-maintenance")
        # The field reassigns the same physical path to manifest generation 2.
        pieces = encode(b"seven!!", 3)
        world.command("manifest.register", stripe=STRIPE, generation=2, data_count=3, size=7,
                      artifact_digest=digest(b"seven!!"),
                      slots=[{"index": i, "node": f"node-{i}", "digest": digest(pieces[i])}
                             for i in range(4)])
        for index, payload in enumerate(("736576", TARGET_HEX, "210000", "370b57")):
            world.observe(index, payload, sequence=1, generation=2)
        gen2 = world.capture("gen2-real", generation=2)
        self.assertEqual(gen2["trusted_slots"], 4)
        return world

    def _build_second_stripe(self, world):
        """A separate damaged stripe whose repaired slot would also want help."""
        artifact = b"nine-nine"
        pieces = encode(artifact, 3)
        world.command("manifest.register", stripe="volume-B", generation=1, data_count=3,
                      size=len(artifact), artifact_digest=digest(artifact),
                      slots=[{"index": i, "node": f"b-node-{i}", "digest": digest(pieces[i])}
                             for i in range(4)])
        for index in (0, 2, 3):
            world.command("fragment.observe", stripe="volume-B", generation=1, index=index,
                          node=f"b-node-{index}", sequence=1, bytes_hex=pieces[index].hex())
        world.command("fragment.observe", stripe="volume-B", generation=1, index=1,
                      node="b-node-1", sequence=1, bytes_hex=STALE_HEX)
        world.capture("b-broken", stripe="volume-B", generation=1)
        world.command("repair.attempt", capture="b-broken")
        return pieces[1].hex()

    def test_proven_history_closes_old_work_and_spare_keeps_full_capacity(self):
        world = self._handover_world("gen2-proven", True)
        self.addCleanup(world.close)
        node1_before = world.node1_writes()
        replies = world.send_claim()
        self.assertTrue(replies[0]["found"])
        closed = world.board.close_historical("wb-1")
        self.assertEqual(closed["status"], "historical_completed")
        # The new generation's path was never written again by the old work.
        self.assertEqual(world.node1_writes(), node1_before)
        self.assertEqual(world.physical_hex("node-1", world.target_path), TARGET_HEX)
        # Gen-2 capture, old-work provenance and spare usage stay separable.
        self.assertEqual(world.board.spare_admissions(), [])
        self.assertIsNone(world.order()["spare_node"])
        self.assertEqual(world.bench_db.execute(
            "SELECT finding FROM capture_findings WHERE capture='gen2-real' AND slot=1").fetchone()[0],
            "trusted")

        # Spare still has its full one-order capacity: a second repair uses it.
        second_hex = self._build_second_stripe(world)
        world.board.issue_writeback("b-broken", "wb-2")
        spare_order = world.board.assign_spare("wb-2", SPARE_NODE, "volume-B/gen1/slot-1-spare.bin")
        self.assertEqual(spare_order["spare_node"], SPARE_NODE)
        self.assertEqual(world.controller.spare_capacity(SPARE_NODE), 0)
        attempt = world.board.redeliver("wb-2")
        receipts = world.send_order_and_execute("wb-2", attempt)
        self.assertTrue(receipts[0]["executed"])
        self.assertEqual(world.physical_hex(SPARE_NODE, "volume-B/gen1/slot-1-spare.bin"), second_hex)
        world.deliver_receipts(f"receipt-wb-2-{attempt}")
        world.board.ingest_receipts()
        verified = world.board.verify_spare("wb-2", second_hex)
        self.assertEqual(verified["status"], "spare_completed")
        self.assertEqual(world.controller.write_count(SPARE_NODE), 1)

    def test_unproven_history_must_use_spare_and_second_borrow_is_refused(self):
        world = self._handover_world("gen2-unproven", False)
        self.addCleanup(world.close)
        replies = world.send_claim()
        self.assertFalse(replies[0]["found"])
        assert_rejected(self, "historical_completion_unproven",
                        world.board.close_historical, "wb-1")

        # The old node path now belongs to the new generation and is off limits.
        assigned = world.board.assign_spare("wb-1", SPARE_NODE, world.spare_path)
        self.assertEqual(assigned["status"], "spare_assigned")
        node1_before = world.node1_writes()
        attempt = world.board.redeliver("wb-1")
        receipts = world.send_order_and_execute("wb-1", attempt)
        self.assertTrue(receipts[0]["executed"])
        self.assertEqual(receipts[0]["node"], SPARE_NODE)
        # Nothing was written back onto the handed-over node-1 path.
        self.assertEqual(world.node1_writes(), node1_before)
        self.assertEqual(world.physical_hex(SPARE_NODE, world.spare_path), TARGET_HEX)
        world.deliver_receipts(f"receipt-wb-1-{attempt}")
        world.board.ingest_receipts()
        checked = world.board.verify_spare("wb-1", TARGET_HEX)
        self.assertEqual(checked["status"], "spare_completed")
        self.assertEqual(checked["historical"], "unknown")

        # A second repair tries to borrow the same spare: the workbench refuses.
        self._build_second_stripe(world)
        world.board.issue_writeback("b-broken", "wb-2")
        assert_rejected(self, "spare_capacity_exhausted",
                        world.board.assign_spare, "wb-2", SPARE_NODE,
                        "volume-B/gen1/slot-1-spare.bin")
        # An order that bypasses the bench and reaches the controller is also
        # turned away without touching spare media.
        forged = {"kind": "writeback_order", "order_id": "wb-2", "node": "b-node-1",
                  "media_path": "volume-B/gen1/slot-1.bin", "bytes_hex": TARGET_HEX,
                  "attempt": 1, "spare_node": SPARE_NODE,
                  "spare_path": "volume-B/gen1/slot-1-spare.bin"}
        world.bench_box.send("order-wb-2-1", forged, world.secret)
        refused = world.send_order_and_execute("wb-2", 1)
        self.assertFalse(refused[0]["admitted"])
        self.assertIsNone(refused[0]["evidence_id"])
        self.assertEqual(world.controller.write_count(SPARE_NODE, world.spare_path), 1)

        # New generation, old-work history and actual spare write stay separable.
        self.assertEqual(world.bench_db.execute(
            "SELECT finding FROM capture_findings WHERE capture='gen2-real' AND slot=1").fetchone()[0],
            "trusted")
        self.assertEqual(world.order()["historical"], "unknown")
        self.assertEqual(world.controller.execution("wb-1")["node"], SPARE_NODE)
        admissions = world.controller.spare_admissions()
        self.assertEqual(len(admissions), 1)
        self.assertEqual(admissions[0]["order_id"], "wb-1")


class RestartAfterSecondDisconnectTests(TestCase):
    def setUp(self):
        self.temp = self.enterContext(TemporaryDirectory())

    def _settle(self, world, order_id, observed_hex):
        world.deliver_receipts(*(p.name[:-5] for p in world.node_box.outgoing.glob("receipt-*.json")))
        world.board.ingest_receipts()
        return world.board.verify_spare(order_id, observed_hex)

    def _build_proven_world(self):
        helper = GenerationHandoverTests()
        helper.temp = self.temp
        world = helper._handover_world("restart-proven", True)
        world.send_claim()
        world.board.close_historical("wb-1")
        second_hex = helper._build_second_stripe(world)
        world.board.issue_writeback("b-broken", "wb-2")
        world.board.assign_spare("wb-2", SPARE_NODE, "volume-B/gen1/slot-1-spare.bin")
        attempt = world.board.redeliver("wb-2")
        world.send_order_and_execute("wb-2", attempt)
        self._settle(world, "wb-2", second_hex)
        world.close()
        return world, second_hex

    def _build_unproven_world(self):
        helper = GenerationHandoverTests()
        helper.temp = self.temp
        world = helper._handover_world("restart-unproven", False)
        world.send_claim()
        world.board.assign_spare("wb-1", SPARE_NODE, world.spare_path)
        attempt = world.board.redeliver("wb-1")
        world.send_order_and_execute("wb-1", attempt)
        self._settle(world, "wb-1", TARGET_HEX)
        world.close()
        return world

    def test_reopened_books_redeliver_without_reviving_or_double_writing(self):
        proven, second_hex = self._build_proven_world()
        unproven = self._build_unproven_world()

        for previous in (proven, unproven):
            world = TestWorld.reopen_world(previous)
            self.addCleanup(world.close)
            status_before = {row["order_id"]: row["status"] for row in world.board.orders()}
            history_before = {row["order_id"]: row["historical"] for row in world.board.orders()}
            events_before = len(world.board.events())
            spare_before = world.controller.write_count(SPARE_NODE)
            node1_before = world.node1_writes()

            # Replay every archived order file through the normal file exchange.
            order_files = sorted(p.name[:-5] for p in world.bench_box.archive.glob("order-*.json"))
            for name in order_files:
                world.bench_box.resend(name)
            pump = world.controller.pump_orders()
            self.assertTrue(all(not receipt["executed"] for receipt in pump))
            world.deliver_receipts(*(p.name[:-5] for p in world.node_box.outgoing.glob("receipt-*.json")))
            world.board.ingest_receipts()

            # Historical/closed tickets never flip back to an earlier state.
            self.assertEqual({row["order_id"]: row["status"] for row in world.board.orders()},
                             status_before)
            self.assertEqual({row["order_id"]: row["historical"] for row in world.board.orders()},
                             history_before)
            # No spare double-write, no rewrite of the handed-over node.
            self.assertEqual(world.controller.write_count(SPARE_NODE), spare_before)
            self.assertEqual(world.node1_writes(), node1_before)
            self.assertGreaterEqual(len(world.board.events()), events_before)

            # Old claim files redeliver to the same durable answers.
            claim_files = sorted(p.name[:-5] for p in world.bench_box.archive.glob("claim-*.json"))
            for name in claim_files:
                world.bench_box.resend(name)
                world.controller.pump_claims()
            world.deliver_receipts(*(p.name[:-5] for p in world.node_box.outgoing.glob("claim-reply-*.json")))
            world.board.ingest_claim_replies()
            self.assertEqual({row["order_id"]: row["status"] for row in world.board.orders()},
                             status_before)

        # Admissions and evidence survive the restart and remain independently
        # queryable on both reopened books.
        proven_again = TestWorld.reopen_world(proven)
        self.addCleanup(proven_again.close)
        admissions = proven_again.board.spare_admissions()
        self.assertEqual([row["order_id"] for row in admissions], ["wb-2"])
        self.assertEqual(proven_again.controller.write_count(SPARE_NODE), 1)
        self.assertEqual(proven_again.physical_hex(SPARE_NODE, "volume-B/gen1/slot-1-spare.bin"),
                         second_hex)

        unproven_again = TestWorld.reopen_world(unproven)
        self.addCleanup(unproven_again.close)
        self.assertEqual([row["order_id"] for row in unproven_again.board.spare_admissions()],
                         ["wb-1"])
        # A brand-new order still can not borrow the consumed spare after restart.
        unproven_again.bench_db.execute(
            "INSERT INTO writeback_orders VALUES "
            "('wb-9','sample',1,1,'node-1','sample/gen1/slot-1.bin',?,'"
            + digest(bytes.fromhex(TARGET_HEX))
            + "','recovered','in_flight','none',NULL,NULL,NULL,1)", (TARGET_HEX,))
        assert_rejected(self, "spare_capacity_exhausted",
                        unproven_again.board.assign_spare, "wb-9", SPARE_NODE, "other/path.bin")
        self.assertEqual(unproven_again.controller.write_count(SPARE_NODE, unproven.spare_path), 1)
