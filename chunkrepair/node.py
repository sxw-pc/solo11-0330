"""An independent storage-node control end. Run standalone against its own SQLite file.

The node never shares a transaction with the workbench.  It owns its manifest view, the bytes
on its medium (one file per stripe/slot), and an append-only delivery ledger.  A delivery is
numbered by the workbench; the node commits the medium and the ledger together before it
answers, and it replays that stored result for every later presentation of the same number.
Physical equality of bytes is never accepted as proof of the node's own past action: only the
ledger entry the node itself created can say that this specific delivery wrote the medium.
"""
import argparse
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import sys
import time

from .repair import PROTOCOL, evidence_for
from .values import canonical, digest, signature

NODE_SCHEMA = """
CREATE TABLE IF NOT EXISTS node_manifest (
    stripe TEXT NOT NULL, generation INTEGER NOT NULL, slot INTEGER NOT NULL,
    node TEXT NOT NULL, digest TEXT NOT NULL,
    PRIMARY KEY(stripe, generation, slot)
);
CREATE TABLE IF NOT EXISTS media_writes (
    stripe TEXT NOT NULL, slot INTEGER NOT NULL, writes INTEGER NOT NULL,
    PRIMARY KEY(stripe, slot)
);
CREATE TABLE IF NOT EXISTS deliveries (
    delivery TEXT PRIMARY KEY,
    ticket TEXT NOT NULL,
    stripe TEXT NOT NULL,
    generation INTEGER NOT NULL,
    slot INTEGER NOT NULL,
    node TEXT NOT NULL,
    bytes_hex TEXT NOT NULL,
    written INTEGER NOT NULL,
    receipt TEXT,
    message TEXT NOT NULL,
    response TEXT NOT NULL
);
"""


def connect(database):
    database = sqlite3.connect(database, isolation_level=None)
    database.row_factory = sqlite3.Row
    database.execute("PRAGMA busy_timeout = 5000")
    return database


def initialize(control):
    control.executescript(NODE_SCHEMA)


def register(control, stripe, generation, slot, node, expected_digest):
    control.execute("INSERT OR REPLACE INTO node_manifest VALUES (?,?,?,?,?)",
                    (stripe, generation, slot, node, expected_digest))
    control.execute("INSERT OR IGNORE INTO media_writes VALUES (?,?,0)", (stripe, slot))


def media_path(root, stripe, slot):
    return Path(root) / "media" / f"{stripe}.{slot}.bin"


def read_media(root, stripe, slot):
    path = media_path(root, stripe, slot)
    return path.read_bytes() if path.exists() else None


def write_media(root, stripe, slot, data):
    path = media_path(root, stripe, slot)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name("." + path.name + ".partial")
    temporary.write_bytes(data)
    temporary.replace(path)


def write_count(control, stripe, slot):
    record = control.execute("SELECT writes FROM media_writes WHERE stripe=? AND slot=?",
                             (stripe, slot)).fetchone()
    return record["writes"] if record else 0


def _stored(control, delivery):
    return control.execute("SELECT * FROM deliveries WHERE delivery=?", (delivery,)).fetchone()


def already_integrated(control, delivery):
    prior = _stored(control, delivery)
    return json.loads(prior["response"]) if prior is not None else None


def integrate(control, root, request):
    """Apply one numbered request durably, or replay the outcome this node already recorded."""
    if request.get("protocol") != PROTOCOL:
        return {"protocol": PROTOCOL, "delivery": request.get("delivery"), "ticket": None,
                "slot": None, "bytes_hex": None, "written": 0, "receipt": None,
                "evidence": None, "message": "unknown_protocol"}
    delivery = request["delivery"]
    control.execute("BEGIN IMMEDIATE")
    try:
        prior = _stored(control, delivery)
        if prior is not None:
            control.commit()
            return json.loads(prior["response"])
        stripe, slot, node = request["stripe"], request["slot"], request["node"]
        wanted = request["bytes_hex"]
        target = control.execute("SELECT * FROM node_manifest WHERE stripe=? AND slot=? "
                                 "ORDER BY generation DESC LIMIT 1", (stripe, slot)).fetchone()
        fresh = (target is not None and target["generation"] == request["generation"]
                 and target["node"] == node and target["digest"] == request["expected_digest"])
        if not fresh:
            written, message = 0, "superseded_manifest"
        else:
            current = read_media(root, stripe, slot)
            if current == bytes.fromhex(wanted):
                written, message = 0, "already_equal"
            else:
                write_media(root, stripe, slot, bytes.fromhex(wanted))
                control.execute("INSERT OR IGNORE INTO media_writes VALUES (?,?,1)", (stripe, slot))
                control.execute("UPDATE media_writes SET writes=writes+1 WHERE stripe=? AND slot=?",
                                (stripe, slot))
                written, message = 1, "written"
        receipt = signature(["receipt", delivery, written]) if written else None
        evidence = evidence_for(delivery, written, slot, wanted, node) if written else None
        response = {"protocol": PROTOCOL, "delivery": delivery, "ticket": request["ticket"],
                    "slot": slot, "bytes_hex": wanted, "written": written,
                    "receipt": receipt, "evidence": evidence, "message": message}
        control.execute("INSERT INTO deliveries VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                        (delivery, request["ticket"], stripe, request["generation"], slot, node,
                         wanted, written, receipt, message, canonical(response)))
        control.commit()
        return response
    except BaseException:
        control.rollback()
        raise


def verify(control, root, request):
    """Re-read the medium for one slot and report its digest, never a fabricated match."""
    stripe, slot = request["stripe"], request["slot"]
    current = read_media(root, stripe, slot)
    digest_now = digest(current) if current is not None else None
    return {"protocol": PROTOCOL, "probe": request["probe"], "delivery": request["delivery"],
            "slot": slot, "digest": digest_now,
            "matches": current is not None and digest_now == request["expected_digest"],
            "writes": write_count(control, stripe, slot)}


def probe(control, response, request):
    """A request whose delivery already has a durable outcome replays that stored result."""
    return already_integrated(control, request["delivery"]) == response


def answer(root, exchange, response):
    target = Path(exchange) / f"response-{response['delivery']}.json"
    temporary = target.with_name("." + target.name + ".partial")
    temporary.write_text(json.dumps(response, sort_keys=True, ensure_ascii=True) + "\n", encoding="utf-8")
    temporary.replace(target)


def answer_verification(exchange, result):
    target = Path(exchange) / f"verify-result-{result['probe']}.json"
    temporary = target.with_name("." + target.name + ".partial")
    temporary.write_text(json.dumps(result, sort_keys=True, ensure_ascii=True) + "\n", encoding="utf-8")
    temporary.replace(target)


def load(root, exchange, control, pending=None):
    """Consume every file on the exchange, in order, then answer each one.

    A request that names a delivery the node already recorded gets that same stored answer and
    no second write; a verification probe only re-reads the medium.  An optional ``pending``
    hook inspects each request after its durable outcome exists but before the answer is
    published, which is how a lost acknowledgement is staged.
    """
    handled = 0
    for path in sorted(Path(exchange).glob("request-*.json")):
        request = json.loads(path.read_text(encoding="utf-8"))
        replay = already_integrated(control, request.get("delivery"))
        if replay is not None:
            response = replay
        else:
            response = integrate(control, root, request)
            if pending is not None:
                pending(request, response)
        answer(root, exchange, response)
        handled += 1
    for path in sorted(Path(exchange).glob("verify-*.json")):
        request = json.loads(path.read_text(encoding="utf-8"))
        answer_verification(exchange, verify(control, root, request))
        handled += 1
    return handled


def serve(root, exchange, control, idle=0.05):
    """Serve until a request arrives, answer it, and hand control back to the caller."""
    while True:
        if load(root, exchange, control):
            return
        time.sleep(idle)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True)
    parser.add_argument("--exchange", required=True)
    arguments = parser.parse_args(argv)
    root = Path(arguments.root)
    root.mkdir(parents=True, exist_ok=True)
    with closing(connect(root / "control.sqlite")) as control:
        initialize(control)
        serve(root, arguments.exchange, control)
    return 0


if __name__ == "__main__":
    sys.exit(main())
