"""Pin the current physical inventory and classify every expected fragment."""
from .coding import decode_hex, width
from .inventory import address, latest_observation, manifest, slots
from .store import row, rows
from .values import digest, fields, require, signature, text


def classify(observation, declaration, expected_width):
    base = {"slot": declaration["slot"], "node": declaration["node"]}
    if observation is None:
        return {**base, "sequence": None, "finding": "unobserved", "bytes_hex": None}
    payload = observation["bytes_hex"]
    sequence = observation["sequence"]
    if payload is None:
        finding = "reported_missing"
    else:
        raw = decode_hex(payload)
        if observation["node"] != declaration["node"]:
            finding = "misplaced"
        elif len(raw) != expected_width:
            finding = "wrong_width"
        elif digest(raw) != declaration["expected_digest"]:
            finding = "digest_mismatch"
        else:
            finding = "trusted"
    return {**base, "sequence": sequence, "finding": finding,
            "bytes_hex": payload if finding == "trusted" else None}


def capture_row(database, capture):
    current = row(database, "SELECT * FROM inventory_captures WHERE capture=?", capture)
    require(current is not None, "unknown_capture", capture=capture)
    return current


def capture_findings(database, capture):
    return rows(database, "SELECT * FROM capture_findings WHERE capture=? ORDER BY slot", capture)


def pin(database, args):
    fields(args, ("capture", "stripe", "generation"))
    capture = text(args["capture"], "capture")
    stripe, generation = address(args)
    contract = manifest(database, stripe, generation)
    previous = row(database, "SELECT * FROM inventory_captures WHERE capture=?", capture)
    if previous:
        require((previous["stripe"], previous["generation"]) == (stripe, generation), "capture_identity_conflict")
        return {"status": "capture_already_pinned", "fingerprint": previous["fingerprint"]}
    expected_width = width(contract["size"], contract["data_count"])
    observations = [classify(latest_observation(database, stripe, generation, declaration["slot"]),
                             declaration, expected_width) for declaration in slots(database, stripe, generation)]
    count = sum(item["finding"] == "trusted" for item in observations)
    status = "capture_has_quorum" if count >= contract["data_count"] else "capture_partial"
    fingerprint = signature([contract["manifest_fingerprint"], observations])
    database.execute("INSERT INTO inventory_captures VALUES (?,?,?,?,?,?)",
                     (capture, stripe, generation, status, count, fingerprint))
    database.executemany("INSERT INTO capture_findings VALUES (?,?,?,?,?,?)",
                         [(capture, item["slot"], item["node"], item["sequence"], item["finding"],
                           item["bytes_hex"]) for item in observations])
    return {"status": status, "capture": capture, "trusted_slots": count, "fingerprint": fingerprint,
            "faults": [{key: value for key, value in item.items() if key != "bytes_hex"}
                       for item in observations if item["finding"] != "trusted"]}
