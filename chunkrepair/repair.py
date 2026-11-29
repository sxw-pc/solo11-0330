"""Verify reconstruction against the pinned manifest and immutable observations.

Beyond the in-database repair decision, this module drives the physical
writeback lifecycle. A workbench order is only "done" once a normal observation
plus a fresh inventory capture (or an explicit spare re-check) proves the bytes
that really landed on node media. Evidence ids come exclusively from the node
controller; equal bytes on media never substitute for an order execution.
"""
import secrets

from .coding import decode_hex, reconstruct, width, xor_fragments
from .findings import capture_findings, capture_row
from .inventory import manifest, slots
from .store import row, rows, transaction
from .values import canonical, fields, parse_json, require, signature, text


IN_FLIGHT_STATUSES = ("in_flight", "spare_assigned", "spare_awaiting_verification")
CLOSED_STATUSES = ("delivered", "historical_completed", "spare_completed")
SPARE_SHIFT = "shift-1"


def repair_decision(database, capture):
    return row(database, "SELECT * FROM repair_decisions WHERE capture=?", capture)


def attempt(database, args):
    fields(args, ("capture",))
    capture = text(args["capture"], "capture")
    selection = capture_row(database, capture)
    saved = repair_decision(database, capture)
    if saved:
        return parse_json(saved["explanation"])
    stripe, generation = selection["stripe"], selection["generation"]
    contract = manifest(database, stripe, generation)
    trusted = {entry["slot"]: decode_hex(entry["bytes_hex"])
               for entry in capture_findings(database, capture) if entry["finding"] == "trusted"}
    expected = {entry["slot"]: entry["expected_digest"] for entry in slots(database, stripe, generation)}
    outcome = reconstruct(trusted, expected, contract["data_count"], contract["size"], contract["artifact_digest"])
    outcome.update(capture=capture, input_fingerprint=selection["fingerprint"])
    database.execute("INSERT INTO repair_decisions VALUES (?,?,?,?,?,?)",
                     (capture, outcome["status"], outcome.get("repaired_slot"), outcome.get("artifact_digest"),
                      outcome.get("bytes_hex"), canonical(outcome)))
    return outcome


def rebuilt_slot_bytes(database, capture):
    """Derive the single rebuilt fragment from the pinned capture, not memory."""
    selection = capture_row(database, capture)
    stripe, generation = selection["stripe"], selection["generation"]
    contract = manifest(database, stripe, generation)
    trusted = {entry["slot"]: decode_hex(entry["bytes_hex"])
               for entry in capture_findings(database, capture) if entry["finding"] == "trusted"}
    expected = {entry["slot"]: entry["expected_digest"] for entry in slots(database, stripe, generation)}
    require(len(expected) - len(trusted) == 1, "writeback_needs_single_rebuilt_slot",
            trusted_slots=len(trusted), total_slots=len(expected))
    repaired = next(index for index in expected if index not in trusted)
    payload = xor_fragments([trusted[index] for index in sorted(trusted)])
    require(len(payload) == width(contract["size"], contract["data_count"]), "writeback_width_mismatch")
    from .values import digest
    require(digest(payload) == expected[repaired], "writeback_digest_mismatch", slot=repaired)
    return repaired, payload


class WritebackBoard:
    """Workbench-side lifecycle for one in-flight order and one spare node."""

    def __init__(self, database, mailbox, secret):
        self.database = database
        self.mailbox = mailbox
        self.secret = secret

    # --- shared helpers -------------------------------------------------
    def _event(self, order_id, event, **detail):
        with transaction(self.database, write=True):
            self.database.execute("INSERT INTO writeback_events(order_id, event, detail) VALUES (?,?,?)",
                                  (order_id, event, canonical(detail)))

    def _order(self, order_id):
        record = row(self.database, "SELECT * FROM writeback_orders WHERE order_id=?", order_id)
        require(record is not None, "unknown_writeback_order", order_id=order_id)
        return record

    def _save(self, record, status, *, historical=None, spare_node=None,
              spare_path=None, evidence_id=None):
        with transaction(self.database, write=True):
            self.database.execute(
                """UPDATE writeback_orders SET status=?, historical=coalesce(?, historical),
                       spare_node=coalesce(?, spare_node), spare_path=coalesce(?, spare_path),
                       evidence_id=coalesce(?, evidence_id), updated_seq=updated_seq+1
                   WHERE order_id=?""",
                (status, historical, spare_node, spare_path, evidence_id, record["order_id"]))

    def orders(self):
        return rows(self.database, "SELECT * FROM writeback_orders ORDER BY order_id")

    def events(self, order_id=None):
        if order_id is None:
            return rows(self.database, "SELECT * FROM writeback_events ORDER BY seq")
        return rows(self.database, "SELECT * FROM writeback_events WHERE order_id=? ORDER BY seq", order_id)

    def spare_admissions(self):
        return rows(self.database, "SELECT * FROM spare_admissions ORDER BY assigned_seq")

    # --- 1. issue a work order for a genuine rebuilt slot ---------------
    def issue_writeback(self, capture, order_id):
        capture = text(capture, "capture")
        order_id = text(order_id, "order_id")
        decision = repair_decision(self.database, capture)
        require(decision is not None and decision["status"] == "repair_verified",
                "writeback_source_not_verified", capture=capture)
        require(decision["repaired_slot"] is not None, "writeback_not_needed",
                reason="capture_already_complete", capture=capture)
        existing = row(self.database, "SELECT status FROM writeback_orders WHERE order_id=?", order_id)
        if existing is not None:
            return self._order(order_id)
        with transaction(self.database):
            inflight = rows(self.database,
                            "SELECT order_id FROM writeback_orders WHERE status IN (?,?,?)",
                            *IN_FLIGHT_STATUSES)
        require(not inflight, "writeback_capacity_one_in_flight",
            in_flight=[item["order_id"] for item in inflight])
        slot, payload = rebuilt_slot_bytes(self.database, capture)
        selection = capture_row(self.database, capture)
        stripe, generation = selection["stripe"], selection["generation"]
        placement = row(self.database,
                        "SELECT node FROM stripe_slots WHERE stripe=? AND generation=? AND slot=?",
                        stripe, generation, slot)
        target_node = placement["node"]
        target_path = f"{stripe}/gen{generation}/slot-{slot}.bin"
        from .values import digest
        with transaction(self.database, write=True):
            self.database.execute(
                "INSERT INTO writeback_orders VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (order_id, stripe, generation, slot, target_node, target_path, payload.hex(),
                 digest(payload), capture, "in_flight", "none", None, None, None, 1))
            self.database.execute("INSERT INTO writeback_events(order_id, event, detail) VALUES (?,?,?)",
                                  (order_id, "order_issued",
                                   canonical({"capture": capture, "slot": slot, "node": target_node,
                                              "attempt": 1})))
        order = {"kind": "writeback_order", "order_id": order_id, "node": target_node,
                 "media_path": target_path, "bytes_hex": payload.hex(), "attempt": 1}
        self.mailbox.send(f"order-{order_id}-1", order, self.secret)
        return self._order(order_id)

    # --- normal delivery: prove it via ordinary observation + capture ---
    def ingest_receipts(self):
        """Consume receipts; physical truth still has to be proven separately."""
        from .engine import unseal
        outcomes = []
        for path, envelope_document in self.mailbox.read_incoming(self.secret):
            receipt = unseal(envelope_document, self.secret)
            require(receipt.get("kind") == "writeback_receipt", "unexpected_message",
                    kind=receipt.get("kind"))
            outcomes.append(self._handle_receipt(receipt))
            self.mailbox.archive_document(path)
        return outcomes

    def _handle_receipt(self, receipt):
        record = self._order(receipt["order_id"])
        if not receipt["admitted"]:
            self._event(record["order_id"], "spare_capacity_rejected",
                        spare_node=receipt["node"], attempt=receipt["attempt"])
            return {"order_id": record["order_id"], "status": record["status"],
                    "result": "spare_capacity_rejected"}
        if receipt["evidence_id"] == record["evidence_id"] and record["status"] in CLOSED_STATUSES:
            self._event(record["order_id"], "duplicate_receipt_ignored",
                        evidence_id=receipt["evidence_id"], attempt=receipt["attempt"])
            return {"order_id": record["order_id"], "status": record["status"],
                    "result": "duplicate_receipt_ignored"}
        require(receipt["digest"] == record["expected_digest"], "receipt_digest_mismatch",
                order_id=record["order_id"])
        if record["status"] == "spare_assigned":
            self._save(record, "spare_awaiting_verification", evidence_id=receipt["evidence_id"])
            self._event(record["order_id"], "spare_receipt_received",
                        spare_node=receipt["node"], evidence_id=receipt["evidence_id"],
                        executed=receipt["executed"], attempt=receipt["attempt"])
            return {"order_id": record["order_id"], "status": "spare_awaiting_verification",
                    "result": "awaiting_physical_recheck"}
        self._save(record, "in_flight", evidence_id=receipt["evidence_id"])
        self._event(record["order_id"], "receipt_received", node=receipt["node"],
                    evidence_id=receipt["evidence_id"], executed=receipt["executed"],
                    attempt=receipt["attempt"])
        return {"order_id": record["order_id"], "status": "in_flight",
                "result": "receipt_recorded_physical_verification_required"}

    def confirm_delivery(self, capture, order_id=None, historical="proven"):
        """Close a normal order only after a fresh capture trusts the slot."""
        selection = capture_row(self.database, capture)
        if order_id is None:
            record = rows(self.database,
                          "SELECT * FROM writeback_orders WHERE stripe=? AND generation=? AND status=?",
                          selection["stripe"], selection["generation"], "in_flight")
            require(len(record) == 1, "no_in_flight_order_for_capture", capture=capture)
            order = record[0]
        else:
            order = self._order(order_id)
            require(order["status"] == "in_flight", "order_not_in_flight",
                    order_id=order_id, status=order["status"])
        require(historical in ("proven", "unknown"), "invalid_historical_marker", historical=historical)
        self._require_trusted_slot(capture, order)
        self._save(order, "delivered", historical=historical)
        self._event(order["order_id"], "delivery_confirmed", capture=capture,
                    evidence_id=order["evidence_id"], historical=historical)
        return self._order(order["order_id"])

    def _require_trusted_slot(self, capture, order):
        finding = row(self.database,
                      "SELECT * FROM capture_findings WHERE capture=? AND slot=?", capture, order["slot"])
        require(finding is not None and finding["finding"] == "trusted",
                "physical_verification_failed", capture=capture, slot=order["slot"])
        payload = decode_hex(finding["bytes_hex"])
        from .values import digest
        require(digest(payload) == order["expected_digest"], "physical_verification_digest_mismatch",
                capture=capture, slot=order["slot"])
        return payload

    # --- 2. lost-receipt handshake --------------------------------------
    def open_evidence_claim(self, order_id, nonce=None):
        record = self._order(order_id)
        require(record["status"] in IN_FLIGHT_STATUSES, "order_not_in_flight",
                order_id=order_id, status=record["status"])
        nonce = nonce or secrets.token_hex(16)
        claim = {"kind": "evidence_claim", "order_id": order_id, "nonce": nonce}
        self.mailbox.send(f"claim-{order_id}-{nonce}", claim, self.secret)
        self._event(order_id, "evidence_claim_opened", nonce=nonce)
        return nonce

    def ingest_claim_replies(self):
        from .engine import unseal
        results = []
        for path, envelope_document in self.mailbox.read_incoming(self.secret):
            reply = unseal(envelope_document, self.secret)
            require(reply.get("kind") == "claim_reply", "unexpected_message", kind=reply.get("kind"))
            results.append(self._handle_claim_reply(reply))
            self.mailbox.archive_document(path)
        return results

    def _handle_claim_reply(self, reply):
        record = self._order(reply["order_id"])
        nonce = text(reply["nonce"], "nonce")
        if not reply["found"]:
            self._event(record["order_id"], "evidence_not_found", nonce=nonce)
            return {"order_id": record["order_id"], "found": False,
                    "status": record["status"], "result": "fresh_delivery_required"}
        evidence = reply["evidence"]
        require(evidence["order_id"] == record["order_id"], "evidence_identity_mismatch")
        require(evidence["digest"] == record["expected_digest"], "evidence_digest_mismatch")
        if record["status"] == "spare_assigned":
            self._save(record, "spare_awaiting_verification", evidence_id=evidence["evidence_id"])
        self._event(record["order_id"], "evidence_accepted", nonce=nonce,
                    evidence_id=evidence["evidence_id"], node=evidence["node"],
                    media_path=evidence["media_path"], executed_seq=evidence["executed_seq"])
        return {"order_id": record["order_id"], "found": True, "evidence_id": evidence["evidence_id"],
                "status": self._order(record["order_id"])["status"]}

    def close_historical(self, order_id):
        """Close as historical completion only with controller-held evidence."""
        record = self._order(order_id)
        evidence_event = row(
            self.database,
            """SELECT detail FROM writeback_events WHERE order_id=? AND event='evidence_accepted'
               ORDER BY seq DESC LIMIT 1""", order_id)
        require(evidence_event is not None, "historical_completion_unproven", order_id=order_id)
        self._save(record, "historical_completed", historical="proven",
                   evidence_id=parse_json(evidence_event["detail"])["evidence_id"])
        self._event(order_id, "closed_historical", evidence_id=parse_json(evidence_event["detail"]))
        return self._order(order_id)

    # --- redelivery of the exact same work (idempotent on the node) -----
    def redeliver(self, order_id):
        record = self._order(order_id)
        require(record["status"] in IN_FLIGHT_STATUSES, "order_not_in_flight",
                order_id=order_id, status=record["status"])
        with transaction(self.database, write=True):
            updated = row(self.database,
                          "SELECT updated_seq FROM writeback_orders WHERE order_id=?", order_id)
            attempt = updated["updated_seq"] + 1
            self.database.execute("UPDATE writeback_orders SET updated_seq=? WHERE order_id=?",
                                  (attempt, order_id))
        order = {"kind": "writeback_order", "order_id": order_id, "node": record["target_node"],
                 "media_path": record["target_path"], "bytes_hex": record["bytes_hex"],
                 "attempt": attempt}
        if record["spare_node"]:
            order.update(spare_node=record["spare_node"], spare_path=record["spare_path"])
        self.mailbox.send(f"order-{order_id}-{attempt}", order, self.secret)
        self._event(order_id, "order_redelivered", attempt=attempt,
                    spare_node=record["spare_node"])
        return attempt

    # --- 3. hand over to the single spare node for the shift ------------
    def assign_spare(self, order_id, spare_node, spare_path):
        record = self._order(order_id)
        require(record["status"] == "in_flight", "spare_only_from_in_flight",
                order_id=order_id, status=record["status"])
        spare_node, spare_path = text(spare_node, "spare_node"), text(spare_path, "spare_path")
        with transaction(self.database):
            occupied = row(self.database,
                           "SELECT order_id FROM spare_admissions WHERE shift=? AND spare_node=?",
                           SPARE_SHIFT, spare_node)
        require(occupied is None, "spare_capacity_exhausted", spare_node=spare_node,
            held_by=occupied["order_id"] if occupied else None)
        with transaction(self.database, write=True):
            self.database.execute("INSERT INTO spare_admissions VALUES (?,?,?,?)",
                                  (SPARE_SHIFT, spare_node, order_id,
                                   row(self.database,
                                       "SELECT coalesce(max(assigned_seq),0)+1 AS next_seq "
                                       "FROM spare_admissions")["next_seq"]))
            self.database.execute(
                "UPDATE writeback_orders SET status='spare_assigned', spare_node=?, spare_path=?,"
                " updated_seq=updated_seq+1 WHERE order_id=?",
                (spare_node, spare_path, order_id))
        self._event(order_id, "spare_assigned", spare_node=spare_node, spare_path=spare_path)
        return self._order(order_id)

    def verify_spare(self, order_id, observed_bytes_hex):
        """The spare slot needs a real re-check of freshly observed bytes."""
        record = self._order(order_id)
        require(record["status"] == "spare_awaiting_verification", "spare_not_awaiting_verification",
                order_id=order_id, status=record["status"])
        payload = decode_hex(observed_bytes_hex)
        from .values import digest
        require(digest(payload) == record["expected_digest"], "spare_recheck_digest_mismatch",
                order_id=order_id)
        self._save(record, "spare_completed", historical="unknown")
        self._event(order_id, "spare_verified", spare_node=record["spare_node"],
                    evidence_id=record["evidence_id"], digest=digest(payload))
        return self._order(order_id)
