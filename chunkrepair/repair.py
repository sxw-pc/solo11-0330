"""Verify reconstruction against pinned inventory and deliver fragments to physical nodes.

A recovery decision filed against an inventory capture establishes only the bytes that a
reconstruction *would* produce.  Turning that into a repair of the physical medium needs a
second, independent act: a write ticket that is delivered over an out-of-band file exchange to
one node at a time, and whose acknowledgement is folded back into the workbench only after the
node has durably recorded the write on its own side.

The two databases never share a transaction.  The node commits the bytes together with an
append-only delivery record before it answers; the workbench's journal records only its own
request envelope and its own decision to dispatch.  If the acknowledgement is lost the
workbench keeps an in-flight intent and asks the node again with the same delivery identifier,
and the node replays its stored result instead of writing a second time.  A resend is never
accepted because the bytes happen to be equal: only the node's ledger entry for that exact
delivery can prove that this work performed the write.
"""
from pathlib import Path

from .coding import decode_hex, encode, reconstruct
from .findings import capture_findings, capture_row
from .inventory import manifest, receive, send, slots
from .store import row, rows
from .values import canonical, digest, fields, parse_json, require, signature, text

DELIVERED = "delivered"
UNCERTAIN = "uncertain"
DELIVERING = "delivering"
PROTOCOL = "chunkrepair.write/1"


def evidence_for(delivery, written, slot, bytes_hex, node):
    """The node's durable proof that one numbered delivery wrote these bytes to this slot."""
    return signature([delivery, written, slot, bytes_hex, node])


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


# --- Tickets -----------------------------------------------------------------------------------


def ticket_row(database, ticket):
    return row(database, "SELECT * FROM write_tickets WHERE ticket=?", ticket)


def tickets_of(database, capture):
    return rows(database, "SELECT * FROM write_tickets WHERE capture=? ORDER BY delivery_node", capture)


def ticket_summary(record):
    return {key: record[key] for key in ("ticket", "capture", "stripe", "generation", "slot",
                                         "node", "delivery_node", "state", "delivery",
                                         "receipt", "message", "prior", "evidence")}


def fragment_width(database, capture):
    trusted = [entry for entry in capture_findings(database, capture) if entry["finding"] == "trusted"]
    require(trusted, "writeback_capture_needs_no_repair")
    return len(decode_hex(trusted[0]["bytes_hex"]))


def create_ticket(database, selection, decision, delivery_node):
    require(decision["status"] == "repair_verified", "writeback_wrong_capture_status")
    repaired = decision["repaired_slot"]
    require(repaired is not None, "writeback_capture_needs_no_repair")
    declared = row(database, "SELECT node, expected_digest FROM stripe_slots "
                             "WHERE stripe=? AND generation=? AND slot=?",
                   selection["stripe"], selection["generation"], repaired)
    require(declared is not None, "writeback_slot_undeclared")
    node = text(delivery_node, "node")
    require(node == declared["node"], "writeback_foreign_node",
            slot=repaired, expected_node=declared["node"])
    require(not tickets_of(database, selection["capture"]), "writeback_capture_already_reserved")
    width = fragment_width(database, selection["capture"])
    contract = manifest(database, selection["stripe"], selection["generation"])
    piece = encode(decode_hex(decision["bytes_hex"]), contract["data_count"])[repaired]
    require(len(piece) == width and digest(piece) == declared["expected_digest"],
            "writeback_slot_not_derivable")
    ticket = f"repair:{selection['capture']}"
    database.execute("INSERT INTO write_tickets VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                     (ticket, selection["capture"], selection["stripe"], selection["generation"],
                      repaired, declared["node"], node, declared["expected_digest"], piece.hex(),
                      DELIVERING, None, None, None, None, None))
    return ticket


def issue(database, args):
    """Open one write ticket for the slot the capture's verified decision rebuilt."""
    fields(args, ("capture", "node"))
    capture, node = text(args["capture"], "capture"), text(args["node"], "node")
    selection = capture_row(database, capture)
    decision = repair_decision(database, capture)
    require(decision is not None and decision["status"] == "repair_verified",
            "writeback_capture_needs_no_repair")
    repaired = decision["repaired_slot"]
    require(repaired is not None, "writeback_capture_needs_no_repair")
    declared = row(database, "SELECT node FROM stripe_slots WHERE stripe=? AND generation=? AND slot=?",
                   selection["stripe"], selection["generation"], repaired)
    require(declared is not None and declared["node"] == node, "writeback_foreign_node",
            slot=repaired, expected_node=declared["node"] if declared else None)
    existing = front_ticket(database, capture)
    if existing is not None:
        require(existing["delivery_node"] == node, "writeback_ticket_identity_conflict")
        return {"status": "writeback_already_issued", "ticket": existing["ticket"],
                "state": existing["state"], "slot": existing["slot"], "node": node}
    ticket = create_ticket(database, selection, decision, node)
    return {"status": "writeback_issued", "ticket": ticket, "slot": repaired, "node": node,
            "state": DELIVERING}


def front_ticket(database, capture):
    """The one ticket that fronts a capture, unless a replacement generation has retired it."""
    for record in rows(database, "SELECT * FROM write_tickets WHERE capture=?", capture):
        if record["state"] == DELIVERED and record["message"] == "history_complete" \
                and row(database, "SELECT 1 FROM stripe_generations WHERE stripe=? AND generation>?",
                        record["stripe"], record["generation"]):
            continue
        return record
    return None


# --- Delivery and acknowledgement --------------------------------------------------------------


def delivery_identity(record, nonce):
    return signature([record["ticket"], record["delivery_node"], nonce])


def request_for(record, delivery):
    return {"protocol": PROTOCOL, "delivery": delivery, "ticket": record["ticket"],
            "stripe": record["stripe"], "generation": record["generation"],
            "slot": record["slot"], "node": record["delivery_node"],
            "expected_digest": record["expected_digest"],
            "bytes_hex": record["expected_bytes_hex"]}


def begin(database, args):
    """Record the intent to deliver one ticket over the named exchange.

    Repeating the command before an acknowledgement resends the same numbered request; the
    node answers from its own durable record instead of writing a second time.
    """
    fields(args, ("ticket", "exchange", "nonce"))
    ticket, exchange, nonce = text(args["ticket"], "ticket"), text(args["exchange"], "exchange"), \
        text(args["nonce"], "nonce")
    record = ticket_row(database, ticket)
    require(record is not None, "unknown_writeback_ticket", ticket=ticket)
    if record["state"] == DELIVERED:
        return {"status": "writeback_already_delivered", **ticket_summary(record)}
    delivery = record["delivery"] or delivery_identity(record, nonce)
    request = request_for(record, delivery)
    path = send(exchange, f"request-{delivery}.json", request)
    database.execute("UPDATE write_tickets SET delivery=?, message=? WHERE ticket=?",
                     (delivery, "request_path=" + path.name, ticket))
    return {"status": "writeback_in_flight", "ticket": ticket, "delivery": delivery,
            "exchange_file": path.name, "slot": record["slot"], "node": record["delivery_node"]}


def responses(exchange):
    return sorted(Path(exchange).glob("response-*.json"))


def select_response(exchange, record, name=None):
    """Pick the node answer for this ticket's exact delivery; never settle for another one."""
    if name is not None:
        return receive(exchange, name)
    candidates = []
    for path in responses(exchange):
        try:
            message = receive(exchange, path.name)
        except (OSError, ValueError):
            continue
        if isinstance(message, dict) and message.get("ticket") == record["ticket"]:
            candidates.append(message)
    require(candidates, "writeback_response_missing", ticket=record["ticket"])
    matching = [message for message in candidates if message.get("delivery") == record["delivery"]]
    require(matching, "writeback_unexpected_delivery", expected_delivery=record["delivery"],
            observed=sorted({message.get("delivery") for message in candidates}))
    return matching[0]


def acknowledge(database, args):
    """Fold a node's own acknowledgement into the workbench, refusing a mere byte match."""
    fields(args, ("ticket", "exchange"), ("response",))
    ticket, exchange = text(args["ticket"], "ticket"), text(args["exchange"], "exchange")
    name = args.get("response")
    if name is not None:
        name = text(name, "response")
    record = ticket_row(database, ticket)
    require(record is not None, "unknown_writeback_ticket", ticket=ticket)
    require(record["delivery"] is not None, "writeback_not_in_flight", ticket=ticket)
    response = select_response(exchange, record, name)
    fields(response, ("protocol", "delivery", "ticket", "written", "receipt", "evidence",
                      "slot", "bytes_hex", "message"))
    require(response["protocol"] == PROTOCOL, "writeback_unknown_protocol")
    require(response["ticket"] == record["ticket"], "writeback_response_wrong_ticket")
    require(response["delivery"] == record["delivery"], "writeback_unexpected_delivery",
            expected_delivery=record["delivery"], observed=response["delivery"])
    if record["state"] == DELIVERED:
        require(response["receipt"] == record["receipt"], "writeback_receipt_conflict")
        return {"status": "writeback_already_delivered", **ticket_summary(record)}
    require(response["slot"] == record["slot"] and response["bytes_hex"] == record["expected_bytes_hex"],
            "writeback_payload_mismatch")
    if response["message"] in ("superseded_manifest", "already_equal"):
        # No numbered write by this delivery happened; the medium merely looked right.  Equal
        # bytes are never promoted into a proof that this work performed the write.
        message = ("superseded_manifest_without_proof" if response["message"] == "superseded_manifest"
                   else "bytes_equal_without_write")
        database.execute("UPDATE write_tickets SET state=?, message=? WHERE ticket=?",
                         (UNCERTAIN, message, ticket))
        return {"status": "writeback_unproven", "ticket": ticket, "provenance": UNCERTAIN,
                "reason": response["message"], "slot": record["slot"], "node": record["delivery_node"]}
    evidence = evidence_for(response["delivery"], response["written"], record["slot"],
                            record["expected_bytes_hex"], record["delivery_node"])
    require(response["message"] == "written" and response["written"] == 1
            and response["evidence"] == evidence, "writeback_response_invalid")
    database.execute("UPDATE write_tickets SET state=?, receipt=?, message=?, evidence=? WHERE ticket=?",
                     (DELIVERED, response["receipt"], "delivered", response["evidence"], ticket))
    return {"status": "writeback_delivered", "ticket": ticket, "provenance": "proven",
            "slot": record["slot"], "node": record["delivery_node"],
            "receipt": response["receipt"], "evidence": response["evidence"]}


# --- Spare node capacity -----------------------------------------------------------------------


def reserve(database, record):
    """Take the spare node's single, durable write slot or fail before delivering."""
    spare = record["delivery_node"]
    capacity = row(database, "SELECT * FROM node_counterparties WHERE node=?", spare)
    require(capacity is not None, "writeback_spare_unknown", node=spare)
    prior = row(database, "SELECT * FROM node_reservations WHERE ticket=?", record["ticket"])
    if prior is not None:
        require(prior["node"] == spare, "writeback_dispatch_node_conflict", node=spare)
        return {"status": "writeback_spare_already_reserved", "node": spare, "ticket": record["ticket"],
                "remaining_capacity": 0}
    require(capacity["restorer_capacity"] == 1, "writeback_spare_exhausted", node=spare)
    require(row(database, "SELECT 1 FROM node_reservations WHERE node=? AND ticket<>?", spare,
                record["ticket"]) is None, "writeback_spare_exhausted", node=spare)
    database.execute("INSERT INTO node_reservations VALUES (?,?,?)",
                     (record["ticket"], spare, "restorer"))
    database.execute("UPDATE node_counterparties SET restorer_capacity=0 WHERE node=?", (spare,))
    return {"status": "writeback_spare_reserved", "node": spare, "ticket": record["ticket"],
            "remaining_capacity": 0}


def dispatch(database, args):
    """Hand an unproven work to the one independent spare node, keeping the prior visible."""
    fields(args, ("ticket", "reason", "node", "fingerprint"))
    ticket, reason = text(args["ticket"], "ticket"), text(args["reason"], "reason")
    node, fingerprint = text(args["node"], "node"), text(args["fingerprint"], "fingerprint")
    record = ticket_row(database, ticket)
    require(record is not None, "unknown_writeback_ticket", ticket=ticket)
    if record["state"] == DELIVERED:
        return {"status": "writeback_already_delivered", **ticket_summary(record)}
    require(record["state"] == UNCERTAIN, "writeback_requires_provenance_first", ticket=ticket)
    prior = parse_json(record["prior"]) if record["prior"] else {}
    require(not prior.get("restorer"), "writeback_already_dispatched", ticket=ticket)
    original = prior.get("original_delivery")
    history = {"original_node": record["node"], "original_delivery": original or record["delivery"],
               "reason": reason, "fingerprint": fingerprint, "prior_provenance": UNCERTAIN,
               "restorer": node}
    existing = row(database, "SELECT * FROM node_reservations WHERE ticket=?", ticket)
    if existing is None:
        reserve(database, {**dict(record), "delivery_node": node})
    else:
        require(existing["node"] == node, "writeback_dispatch_node_conflict", node=node)
    database.execute("UPDATE write_tickets SET delivery_node=?, delivery=NULL, message=?, prior=? "
                     "WHERE ticket=?", (node, "dispatch:" + reason, canonical(history), ticket))
    return {"status": "writeback_dispatched", "ticket": ticket, "node": node, "slot": record["slot"],
            "prior": UNCERTAIN, "remaining_capacity": 0}


def reserve_ticket(database, args):
    """Try to borrow a spare node for another ticket; capacity is per node and durable."""
    fields(args, ("ticket", "node"))
    ticket, node = text(args["ticket"], "ticket"), text(args["node"], "node")
    record = ticket_row(database, ticket)
    require(record is not None, "unknown_writeback_ticket", ticket=ticket)
    require(record["state"] != DELIVERED, "writeback_already_delivered", ticket=ticket)
    return reserve(database, {**dict(record), "delivery_node": node})


# --- Replacement after a manifest change -------------------------------------------------------


def replacement(database, args):
    """Record a replacement generation's real receipt against a *proven* older delivery."""
    fields(args, ("ticket", "capture"))
    ticket, capture = text(args["ticket"], "ticket"), text(args["capture"], "capture")
    record = ticket_row(database, ticket)
    require(record is not None, "unknown_writeback_ticket", ticket=ticket)
    require(record["state"] == DELIVERED and record["message"] == "delivered",
            "writeback_history_unproven", ticket=ticket)
    selection = capture_row(database, capture)
    later = row(database, "SELECT generation FROM stripe_generations WHERE stripe=? AND generation>? "
                          "ORDER BY generation DESC LIMIT 1", record["stripe"], record["generation"])
    require(later is not None, "writeback_replacement_missing")
    require(selection["generation"] == later["generation"], "writeback_replacement_mismatch")
    decision = repair_decision(database, capture)
    require(decision is not None and decision["status"] == "repair_verified",
            "writeback_replacement_unverified")
    entry = next((item for item in capture_findings(database, capture)
                  if item["slot"] == record["slot"]), None)
    require(entry is not None and entry["finding"] == "trusted"
            and entry["bytes_hex"] == record["expected_bytes_hex"],
            "writeback_replacement_not_observed")
    database.execute("UPDATE write_tickets SET message=?, receipt=? WHERE ticket=?",
                     ("history_complete", "replacement:" + capture, ticket))
    return {"status": "writeback_history_complete", "ticket": ticket, "provenance": "proven",
            "slot": record["slot"], "node": record["delivery_node"],
            "replacement_generation": selection["generation"]}


def confirm_superseded(database, args):
    """Mark a delivery unprovable after its manifest generation was replaced."""
    fields(args, ("ticket", "capture"))
    ticket, capture = text(args["ticket"], "ticket"), text(args["capture"], "capture")
    record = ticket_row(database, ticket)
    require(record is not None, "unknown_writeback_ticket", ticket=ticket)
    selection = capture_row(database, capture)
    require(selection["generation"] == record["generation"], "writeback_replacement_mismatch")
    require(record["state"] != DELIVERED, "writeback_ticket_finished", ticket=ticket)
    database.execute("UPDATE write_tickets SET state=?, message=? WHERE ticket=?",
                     (UNCERTAIN, "superseded_manifest_without_proof", ticket))
    return {"status": "writeback_superseded", "ticket": ticket, "provenance": UNCERTAIN,
            "slot": record["slot"], "node": record["delivery_node"]}


# --- Verification of the medium actually written -----------------------------------------------


def verify(database, args):
    """Ask the node to re-read the exact slot from its own medium."""
    fields(args, ("ticket", "exchange", "nonce"))
    ticket, exchange, nonce = text(args["ticket"], "ticket"), text(args["exchange"], "exchange"), \
        text(args["nonce"], "nonce")
    record = ticket_row(database, ticket)
    require(record is not None, "unknown_writeback_ticket", ticket=ticket)
    require(record["state"] == DELIVERED, "writeback_not_delivered", ticket=ticket)
    probe = signature(["verify", ticket, record["delivery"], nonce])
    request = {"protocol": PROTOCOL, "kind": "verify", "probe": probe, "delivery": record["delivery"],
               "ticket": ticket, "stripe": record["stripe"], "slot": record["slot"],
               "node": record["delivery_node"], "expected_digest": record["expected_digest"]}
    path = send(exchange, f"verify-{probe}.json", request)
    return {"status": "writeback_verification_requested", "ticket": ticket, "probe": probe,
            "exchange_file": path.name}


def verify_record(database, args):
    fields(args, ("ticket", "exchange", "probe"))
    ticket, exchange = text(args["ticket"], "ticket"), text(args["exchange"], "exchange")
    probe = text(args["probe"], "probe")
    record = ticket_row(database, ticket)
    require(record is not None, "unknown_writeback_ticket", ticket=ticket)
    result = receive(exchange, f"verify-result-{probe}.json")
    fields(result, ("protocol", "probe", "delivery", "slot", "digest", "matches", "writes"))
    require(result["protocol"] == PROTOCOL and result["probe"] == probe, "writeback_verification_invalid")
    require(result["delivery"] == record["delivery"] and result["slot"] == record["slot"],
            "writeback_verification_invalid")
    require(result["digest"] == record["expected_digest"] and result["matches"] is True,
            "writeback_medium_mismatch", expected=record["expected_digest"], observed=result["digest"])
    return {"status": "writeback_medium_verified", "ticket": ticket, "slot": record["slot"],
            "node": record["delivery_node"], "digest": result["digest"], "writes": result["writes"]}
