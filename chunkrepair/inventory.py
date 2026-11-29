"""Versioned placement manifests and sequence-checked storage-node observations.

The first half of this module is the workbench's manifest/observation domain.
The second half is :class:`NodeController`, an independent process with its own
SQLite file, its own physical media directory and no shared transaction with
the workbench. Communication happens exclusively through sealed mailbox files.
"""
import sqlite3
from datetime import datetime, timezone

from .coding import MAX_ARTIFACT, decode_hex, sha_identifier
from .store import row, rows, transaction
from .values import digest, fields, integer, require, signature, text

CONTROLLER_SCHEMA = """
CREATE TABLE IF NOT EXISTS node_media (
    node TEXT NOT NULL,
    media_path TEXT NOT NULL,
    current_digest TEXT NOT NULL,
    write_seq INTEGER NOT NULL,
    PRIMARY KEY(node, media_path)
);
CREATE TABLE IF NOT EXISTS order_executions (
    order_id TEXT PRIMARY KEY,
    node TEXT NOT NULL,
    media_path TEXT NOT NULL,
    bytes_hex TEXT NOT NULL,
    evidence_id TEXT NOT NULL UNIQUE,
    executed_seq INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS maintenance_writes (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    node TEXT NOT NULL,
    media_path TEXT NOT NULL,
    bytes_hex TEXT NOT NULL,
    reason TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS spare_admissions (
    shift TEXT NOT NULL,
    spare_node TEXT NOT NULL,
    order_id TEXT NOT NULL UNIQUE,
    admitted_seq INTEGER NOT NULL,
    PRIMARY KEY(shift, spare_node)
);
"""


def address(data):
    return text(data["stripe"], "stripe"), integer(data["generation"], "generation", 1)


def manifest(database, stripe, generation):
    contract = row(database, "SELECT * FROM stripe_generations WHERE stripe=? AND generation=?",
                   stripe, generation)
    require(contract is not None, "unknown_stripe_generation", stripe=stripe, generation=generation)
    return contract


def slots(database, stripe, generation):
    return rows(database, "SELECT * FROM stripe_slots WHERE stripe=? AND generation=? ORDER BY slot",
                stripe, generation)


def register(database, args):
    fields(args, ("stripe", "generation", "data_count", "size", "artifact_digest", "slots"))
    stripe, generation = address(args)
    count = integer(args["data_count"], "data_count", 2, 8)
    size = integer(args["size"], "size", 1, MAX_ARTIFACT)
    fingerprint = sha_identifier(args["artifact_digest"], "artifact_digest")
    definitions = args["slots"]
    require(isinstance(definitions, list) and len(definitions) == count + 1, "invalid_slot_count")
    normalized = {}
    nodes = set()
    for item in definitions:
        fields(item, ("index", "node", "digest"))
        index = integer(item["index"], "index", 0, count)
        node = text(item["node"], "node")
        require(index not in normalized, "duplicate_slot", slot=index)
        require(node not in nodes, "duplicate_failure_domain", node=node)
        normalized[index] = (node, sha_identifier(item["digest"], "slot_digest"))
        nodes.add(node)
    manifest_hash = signature([stripe, generation, count, size, fingerprint,
                               [normalized[i] for i in range(count + 1)]])
    existing = row(database, "SELECT manifest_fingerprint FROM stripe_generations WHERE stripe=? AND generation=?",
                   stripe, generation)
    if existing:
        require(existing["manifest_fingerprint"] == manifest_hash, "immutable_manifest_conflict")
        return {"status": "manifest_already_registered", "generation": generation}
    head = row(database, "SELECT coalesce(max(generation),0) AS version FROM stripe_generations WHERE stripe=?",
               stripe)["version"]
    require(generation == head + 1, "manifest_generation_gap", next_generation=head + 1)
    database.execute("INSERT INTO stripe_generations VALUES (?,?,?,?,?,?)",
                     (stripe, generation, count, size, fingerprint, manifest_hash))
    database.executemany("INSERT INTO stripe_slots VALUES (?,?,?,?,?)",
                         [(stripe, generation, i, *normalized[i]) for i in range(count + 1)])
    return {"status": "manifest_registered", "generation": generation, "manifest_digest": manifest_hash}


def observe(database, args):
    fields(args, ("stripe", "generation", "index", "node", "sequence", "bytes_hex"))
    stripe, generation = address(args)
    contract = manifest(database, stripe, generation)
    slot = integer(args["index"], "index", 0, contract["data_count"])
    node = text(args["node"], "node")
    sequence = integer(args["sequence"], "sequence", 1)
    payload = args["bytes_hex"]
    if payload is not None:
        decode_hex(payload)
    declaration = row(database, "SELECT node FROM stripe_slots WHERE stripe=? AND generation=? AND slot=?",
                      stripe, generation, slot)
    require(node == declaration["node"], "foreign_fragment_source", slot=slot, expected_node=declaration["node"])
    latest = row(database, """SELECT sequence, bytes_hex FROM fragment_observations
                              WHERE stripe=? AND generation=? AND slot=? ORDER BY sequence DESC LIMIT 1""",
                 stripe, generation, slot)
    head = latest["sequence"] if latest else 0
    if latest and sequence == head:
        require(latest["bytes_hex"] == payload, "observation_conflict", sequence=sequence)
        return {"status": "observation_repeated", "index": slot, "sequence": sequence}
    require(sequence == head + 1, "observation_sequence_gap", next_sequence=head + 1)
    database.execute("INSERT INTO fragment_observations VALUES (?,?,?,?,?,?)",
                     (stripe, generation, slot, sequence, node, payload))
    return {"status": "observation_recorded", "index": slot, "sequence": sequence}


def latest_observation(database, stripe, generation, slot):
    return row(database, """SELECT * FROM fragment_observations WHERE stripe=? AND generation=? AND slot=?
                            ORDER BY sequence DESC LIMIT 1""", stripe, generation, slot)


def utc_stamp():
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")


class NodeController:
    """The node-side authority: physical writes, durable execution evidence.

    The controller owns a private SQLite file separate from the workbench and a
    directory of real media files. A write counts only when bytes land on the
    media file; every order-bound write additionally produces an execution
    record carrying an unguessable evidence id. Ordinary maintenance writes are
    kept in their own table and can never become order evidence.
    """

    def __init__(self, database, media_root, mailbox, secret, shift="shift-1"):
        self.database = database
        self.media_root = media_root
        self.mailbox = mailbox
        self.secret = secret
        self.shift = shift
        self.database.executescript(CONTROLLER_SCHEMA)
        self.media_root.mkdir(parents=True, exist_ok=True)

    # --- physical media -------------------------------------------------
    def _media_file(self, node, media_path):
        target = (self.media_root / node / media_path).resolve()
        root = self.media_root.resolve()
        require(root in target.parents or target.parent == root, "media_path_escape",
                node=node, media_path=media_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        return target

    def _physical_write(self, node, media_path, payload):
        """Write real bytes and return the monotonic write sequence number."""
        target = self._media_file(node, media_path)
        tmp = target.with_name(target.name + ".tmp")
        tmp.write_bytes(payload)
        tmp.replace(target)
        with transaction(self.database, write=True):
            current = row(self.database,
                          "SELECT write_seq FROM node_media WHERE node=? AND media_path=?",
                          node, media_path)
            next_seq = (current["write_seq"] if current else 0) + 1
            self.database.execute(
                """INSERT INTO node_media VALUES (?,?,?,?)
                   ON CONFLICT(node, media_path) DO UPDATE SET
                       current_digest=excluded.current_digest, write_seq=excluded.write_seq""",
                (node, media_path, digest(payload), next_seq))
        return next_seq

    def seed_media(self, node, media_path, payload):
        """Pre-existing content on a node; never counts as a repair write."""
        return self._physical_write(node, media_path, payload)

    def media_state(self, node, media_path):
        record = row(self.database, "SELECT * FROM node_media WHERE node=? AND media_path=?",
                     node, media_path)
        require(record is not None, "unknown_media", node=node, media_path=media_path)
        target = self._media_file(node, record["node"], record["media_path"])
        physical = target.read_bytes()
        require(digest(physical) == record["current_digest"], "media_digest_drift",
                node=node, media_path=media_path)
        return {"node": node, "media_path": media_path, "bytes_hex": physical.hex(),
                "digest": record["current_digest"], "write_seq": record["write_seq"]}

    def write_count(self, node=None, media_path=None):
        query = "SELECT coalesce(sum(write_seq),0) AS total FROM node_media WHERE 1=1"
        params = []
        if node is not None:
            query += " AND node=?"
            params.append(node)
        if media_path is not None:
            query += " AND media_path=?"
            params.append(media_path)
        return row(self.database, query, *params)["total"]

    # --- the spare node admits at most one order per shift --------------
    def spare_capacity(self, spare_node):
        with transaction(self.database):
            existing = row(self.database,
                           "SELECT order_id FROM spare_admissions WHERE shift=? AND spare_node=?",
                           self.shift, spare_node)
        return 0 if existing else 1

    def _admit_spare(self, spare_node, order_id):
        try:
            with transaction(self.database, write=True):
                self.database.execute("INSERT INTO spare_admissions VALUES (?,?,?,?)",
                                      (self.shift, spare_node, order_id, self._next_audit_seq()))
            return True
        except sqlite3.IntegrityError:
            return False

    def _next_audit_seq(self):
        head = row(self.database, "SELECT coalesce(max(admitted_seq),0) AS head FROM spare_admissions")
        return head["head"] + 1

    # --- order pump -----------------------------------------------------
    def pump_orders(self):
        """Process every sealed work order currently in the incoming mailbox."""
        receipts = []
        for path, message in self.mailbox.read_incoming(self.secret):
            fields(message, ("kind",))
            require(message["kind"] == "writeback_order", "unexpected_message", kind=message["kind"])
            receipts.append(self._handle_order(message))
            self.mailbox.archive_document(path)
        return receipts

    def _handle_order(self, message):
        order_id = text(message["order_id"], "order_id")
        node = text(message["node"], "node")
        media_path = text(message["media_path"], "media_path")
        payload = decode_hex(message["bytes_hex"])
        attempt = integer(message["attempt"], "attempt", 1)
        spare_node = message.get("spare_node")
        if spare_node is not None:
            spare_node = text(spare_node, "spare_node")
            spare_path = text(message["spare_path"], "spare_path")
            if not self._admit_spare(spare_node, order_id):
                return self._issue_receipt(order_id, spare_node, spare_path, payload,
                                           attempt, admitted=False, evidence_id=None,
                                           executed=False, write_seq=None)
            node, media_path = spare_node, spare_path
        with transaction(self.database):
            prior = row(self.database, "SELECT * FROM order_executions WHERE order_id=?", order_id)
        if prior is not None:
            evidence_id = prior["evidence_id"]
            write_seq = prior["executed_seq"]
            executed = False
        else:
            # Physical bytes land first; only afterwards does the durable
            # execution record exist, so a crash before this point leaves
            # neither a write nor a claimable evidence id.
            write_seq = self._physical_write(node, media_path, payload)
            evidence_id = signature([order_id, node, media_path, payload, utc_stamp()])
            with transaction(self.database, write=True):
                self.database.execute("INSERT INTO order_executions VALUES (?,?,?,?,?,?)",
                                      (order_id, node, media_path, payload.hex(), evidence_id, write_seq))
            executed = True
        return self._issue_receipt(order_id, node, media_path, payload, attempt,
                                   admitted=True, evidence_id=evidence_id,
                                   executed=executed, write_seq=write_seq)

    def _issue_receipt(self, order_id, node, media_path, payload, attempt,
                       admitted, evidence_id, executed, write_seq):
        from .engine import seal
        receipt = {"kind": "writeback_receipt", "order_id": order_id, "node": node,
                   "media_path": media_path, "digest": digest(payload), "attempt": attempt,
                   "admitted": admitted, "executed": executed, "evidence_id": evidence_id,
                   "write_seq": write_seq}
        self.mailbox.send(f"receipt-{order_id}-{attempt}", receipt, self.secret)
        return receipt

    # --- ordinary maintenance, deliberately not tied to any order -------
    def maintenance_write(self, node, media_path, payload, reason):
        """A normal maintenance action can fix bytes but never claims an order."""
        write_seq = self._physical_write(node, media_path, payload)
        with transaction(self.database, write=True):
            self.database.execute(
                "INSERT INTO maintenance_writes(node, media_path, bytes_hex, reason) VALUES (?,?,?,?)",
                (node, media_path, payload.hex(), text(reason, "reason")))
        return {"node": node, "media_path": media_path, "digest": digest(payload),
                "write_seq": write_seq, "reason": reason}

    # --- evidence claims for the lost-receipt handshake -----------------
    def pump_claims(self):
        replies = []
        for path, message in self.mailbox.read_incoming(self.secret):
            fields(message, ("kind",))
            require(message["kind"] == "evidence_claim", "unexpected_message", kind=message["kind"])
            order_id = text(message["order_id"], "order_id")
            with transaction(self.database):
                execution = row(self.database,
                                "SELECT * FROM order_executions WHERE order_id=?", order_id)
            if execution is None:
                reply = {"kind": "claim_reply", "order_id": order_id, "nonce": text(message["nonce"], "nonce"),
                         "found": False, "evidence": None}
            else:
                evidence = {"order_id": order_id, "node": execution["node"],
                            "media_path": execution["media_path"], "digest": digest(
                                decode_hex(execution["bytes_hex"])),
                            "evidence_id": execution["evidence_id"],
                            "executed_seq": execution["executed_seq"]}
                reply = {"kind": "claim_reply", "order_id": order_id,
                         "nonce": text(message["nonce"], "nonce"), "found": True, "evidence": evidence}
            from .engine import seal
            self.mailbox.send(f"claim-reply-{order_id}-{message['nonce']}", reply, self.secret)
            replies.append(reply)
            self.mailbox.archive_document(path)
        return replies

    # --- inspection helpers used by the physical tests ------------------
    def execution(self, order_id):
        record = row(self.database, "SELECT * FROM order_executions WHERE order_id=?", order_id)
        return dict(record) if record else None

    def executions(self):
        return rows(self.database, "SELECT * FROM order_executions ORDER BY executed_seq")

    def maintenance_log(self):
        return rows(self.database, "SELECT * FROM maintenance_writes ORDER BY seq")

    def spare_admissions(self):
        return rows(self.database, "SELECT * FROM spare_admissions ORDER BY admitted_seq")
