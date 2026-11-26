"""Verify reconstruction against the pinned manifest and immutable observations."""
from .coding import decode_hex, reconstruct
from .findings import capture_findings, capture_row
from .inventory import manifest, slots
from .store import row
from .values import canonical, fields, parse_json, text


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
