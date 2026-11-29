"""Versioned placement manifests and sequence-checked storage-node observations."""
import json
from pathlib import Path

from .coding import MAX_ARTIFACT, decode_hex, sha_identifier
from .store import row, rows
from .values import fields, integer, require, signature, text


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


# --- Out-of-band file exchange with an independent node control end ----------------------------


def send(root, name, message):
    """Publish one message atomically; a reader never sees a half-written file."""
    root = Path(root)
    require(root.is_dir(), "unknown_exchange_directory", exchange=str(root))
    target = root / name
    temporary = target.with_name("." + target.name + ".partial")
    temporary.write_text(json.dumps(message, sort_keys=True, ensure_ascii=True) + "\n", encoding="utf-8")
    temporary.replace(target)
    return target


def receive(root, name):
    """Read one message without consuming it, so an acknowledgement can be retried."""
    path = Path(root) / name
    require(path.is_file(), "writeback_message_missing", message=name)
    return json.loads(path.read_text(encoding="utf-8"))


def counterparty(database, args):
    """Declare how much write work an independent node control end will accept this shift."""
    fields(args, ("node", "mutating", "restorer"))
    node = text(args["node"], "node")
    mutating = integer(args["mutating"], "mutating", 0, 1)
    restorer = integer(args["restorer"], "restorer", 0, 1)
    row_now = row(database, "SELECT * FROM node_counterparties WHERE node=?", node)
    if row_now is None:
        database.execute("INSERT INTO node_counterparties VALUES (?,?,?)", (node, mutating, restorer))
    else:
        database.execute("UPDATE node_counterparties SET mutating_capacity=?, restorer_capacity=? "
                         "WHERE node=?", (mutating, restorer, node))
    return {"status": "counterparty_declared", "node": node, "mutating": mutating, "restorer": restorer}

