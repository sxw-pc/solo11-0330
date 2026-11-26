"""Execute a validated envelope and durably archive raw commands and decisions."""
from .domain import ACTIONS
from .store import row, transaction
from .values import Rejected, canonical, fields, require, signature, text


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
