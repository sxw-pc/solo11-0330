"""Execute a validated envelope and durably archive raw commands and decisions.

The engine also hosts the file-exchange mailbox used between the workbench and
the independent node controller. The two sides never share a database or a
transaction: every crossing is a sealed JSON document on disk.
"""
import hmac
import json
from hashlib import sha256
from pathlib import Path

from .domain import ACTIONS
from .store import row, transaction
from .values import Rejected, canonical, fields, parse_json, require, signature, text


def envelope(command):
    fields(command, ("id", "action", "args"))
    text(command["id"], "id")
    text(command["action"], "action")
    require(isinstance(command["args"], dict), "invalid_arguments")
    return command


def input_link(previous, seq, raw):
    return signature([previous, seq, raw])


def apply(database, command):
    command = envelope(command)
    raw = canonical(command)
    with transaction(database, write=True):
        existing = row(database, "SELECT raw_input, outcome FROM command_journal WHERE command_id=?",
                       command["id"])
        if existing is not None:
            require(existing["raw_input"] == raw, "command_id_conflict", id=command["id"])
            from .values import parse_json
            return parse_json(existing["outcome"])
        head = row(database, "SELECT last_seq, input_chain FROM journal_head WHERE singleton=1")
        seq = head["last_seq"] + 1
        handler = ACTIONS.get(command["action"])
        database.execute("SAVEPOINT decision")
        try:
            require(handler is not None, "unknown_action", action=command["action"])
            result = handler(database, command["args"])
        except Rejected as rejected:
            database.execute("ROLLBACK TO decision")
            result = rejected.result
        database.execute("RELEASE decision")
        link = input_link(head["input_chain"], seq, raw)
        database.execute("INSERT INTO command_journal VALUES (?,?,?,?,?)",
                         (seq, command["id"], raw, canonical(result), link))
        database.execute("UPDATE journal_head SET last_seq=?, input_chain=? WHERE singleton=1", (seq, link))
        return result


def seal(message, secret):
    """Return a self-contained envelope; the seal covers the canonical body."""
    body = canonical(message)
    token = hmac.new(secret, body.encode("ascii"), sha256).hexdigest()
    return {"body": message, "seal": token}


def unseal(envelope_document, secret):
    """Verify the HMAC seal and return the body, or raise on any tampering."""
    require(isinstance(envelope_document, dict)
            and set(envelope_document) == {"body", "seal"}, "invalid_envelope")
    message = envelope_document["body"]
    token = envelope_document["seal"]
    expected = hmac.new(secret, canonical(message).encode("ascii"), sha256).hexdigest()
    require(isinstance(token, str) and hmac.compare_digest(token, expected), "seal_verification_failed")
    return message


class FileMailbox:
    """Three directories implement two independent, lossy file transports.

    A sender moves a sealed document from its ``outgoing`` into the peer's
    ``incoming``. A receiver moves processed documents into ``archive``.
    Keeping the raw files lets tests re-deliver the exact same work after a
    simulated disconnect and prove physical idempotence.
    """

    def __init__(self, root):
        self.root = Path(root)
        self.outgoing = self.root / "outgoing"
        self.incoming = self.root / "incoming"
        self.archive = self.root / "archive"
        for directory in (self.outgoing, self.incoming, self.archive):
            directory.mkdir(parents=True, exist_ok=True)

    def send(self, name, message, secret):
        target = self.outgoing / f"{name}.json"
        target.write_text(canonical(seal(message, secret)), encoding="utf-8")
        return target

    def deliver(self, name):
        """Simulate the network leg: outgoing file becomes an incoming file."""
        source = self.outgoing / f"{name}.json"
        target = self.incoming / f"{name}.json"
        source.replace(target)
        return target

    def read_incoming(self, secret):
        documents = []
        for path in sorted(self.incoming.glob("*.json")):
            documents.append((path, unseal(parse_json(path.read_text(encoding="utf-8")), secret)))
        return documents

    def archive_document(self, path):
        path.replace(self.archive / path.name)

    def held(self, name):
        """Park an outgoing document so it never crosses to the peer."""
        held = self.root / "held"
        held.mkdir(exist_ok=True)
        (self.outgoing / f"{name}.json").replace(held / f"{name}.json")
        return held / f"{name}.json"

    def restore_held(self, name):
        held = self.root / "held" / f"{name}.json"
        target = self.outgoing / f"{name}.json"
        held.replace(target)
        return target

    def resend(self, name):
        """Re-deliver a document this side previously sent, without rebuilding it."""
        archived = self.archive / f"{name}.json"
        if archived.exists():
            target = self.incoming / f"{name}.json"
            if target.exists():
                target.unlink()
            archived.replace(target)
            return target
        held = self.root / "held" / f"{name}.json"
        if held.exists():
            target = self.outgoing / f"{name}.json"
            held.replace(target)
            return self.deliver(name)
        return self.deliver(name)


def reopen(path):
    """Open a fresh connection against an already initialized SQLite file."""
    from .store import connect
    return connect(path)


def load_fixture(database, fixture_path):
    """Replay the demo-style command fixture through the normal journal path."""
    commands = parse_json(Path(fixture_path).read_text(encoding="utf-8"))
    return [apply(database, command) for command in commands]


def write_secret(path, secret):
    Path(path).write_bytes(secret)


def read_secret(path):
    return Path(path).read_bytes()
