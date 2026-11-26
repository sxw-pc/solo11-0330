"""Issue independent artifact and inventory-diagnostic releases."""
from .findings import capture_findings, capture_row
from .inventory import address, manifest
from .repair import repair_decision
from .store import row
from .values import canonical, fields, one_of, parse_json, require, signature, text


def purpose_of(value):
    return one_of(value, "purpose", ("artifact", "diagnostic"))


def grant(database, args):
    fields(args, ("grant_id", "stripe", "generation", "principal", "purpose"))
    grant_id = text(args["grant_id"], "grant_id")
    stripe, generation = address(args)
    principal, purpose = text(args["principal"], "principal"), purpose_of(args["purpose"])
    manifest(database, stripe, generation)
    require(row(database, "SELECT 1 FROM publication_grants WHERE grant_id=?", grant_id) is None, "grant_identity_exists")
    database.execute("INSERT INTO publication_grants VALUES (?,?,?,?,?,0)",
                     (grant_id, stripe, generation, principal, purpose))
    return {"status": "grant_issued", "purpose": purpose, "grant_id": grant_id}


def revoke(database, args):
    fields(args, ("grant_id",))
    grant_id = text(args["grant_id"], "grant_id")
    cursor = database.execute("UPDATE publication_grants SET revoked=1 WHERE grant_id=? AND revoked=0",
                              (grant_id,))
    require(cursor.rowcount == 1, "grant_not_active")
    return {"status": "grant_revoked", "grant_id": grant_id}


def authorize(database, grant_id, principal, selection, purpose):
    authority = row(database, "SELECT * FROM publication_grants WHERE grant_id=?", grant_id)
    target = (principal, selection["stripe"], selection["generation"], purpose)
    require(authority is not None and not authority["revoked"]
            and tuple(authority[key] for key in ("principal", "stripe", "generation", "purpose")) == target,
            "publication_not_authorized", purpose=purpose)


def artifact_report(database, selection):
    decision = repair_decision(database, selection["capture"])
    require(decision is not None and decision["status"] == "repair_verified", "artifact_proof_unavailable")
    return {"status": "artifact_published", "artifact_digest": decision["artifact_digest"],
            "bytes_hex": decision["bytes_hex"], "repaired_slot": decision["repaired_slot"],
            "verification": ["distinct_slot_quorum", "slot_digests", "xor_parity", "artifact_sha256"]}


def diagnostic_report(database, selection):
    findings = capture_findings(database, selection["capture"])
    return {"status": "diagnostic_published", "trusted_slots": selection["trusted_slots"],
            "inventory_status": selection["status"],
            "locations": [{key: value for key, value in finding.items() if key not in ("capture", "bytes_hex")}
                          for finding in findings]}


def publish(database, args):
    fields(args, ("publication", "grant_id", "principal", "purpose", "capture"))
    publication = text(args["publication"], "publication")
    grant_id = text(args["grant_id"], "grant_id")
    principal = text(args["principal"], "principal")
    purpose = purpose_of(args["purpose"])
    capture = text(args["capture"], "capture")
    selection = capture_row(database, capture)
    authorize(database, grant_id, principal, selection, purpose)
    table, build = {"artifact": ("published_artifacts", artifact_report),
                    "diagnostic": ("published_diagnostics", diagnostic_report)}[purpose]
    prior = row(database, f"SELECT * FROM {table} WHERE publication=?", publication)
    if prior:
        require((prior["grant_id"], prior["capture"]) == (grant_id, capture), "publication_identity_conflict")
        return parse_json(prior["content"])
    report = build(database, selection)
    report.update(publication=publication, capture=capture, generation=selection["generation"],
                  input_fingerprint=selection["fingerprint"])
    report["proof_digest"] = signature(report)
    database.execute(f"INSERT INTO {table} VALUES (?,?,?,?)", (publication, grant_id, capture, canonical(report)))
    return report
