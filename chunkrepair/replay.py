"""Rebuild business projections and results without using archived decisions."""
from contextlib import closing

from .engine import apply, input_link
from .store import connect, initialize, projection_names, row, snapshot, transaction
from .values import canonical, parse_json


def replay_commands(source, rebuilt, differences):
    previous = "genesis"
    count = 0
    for entry in source.execute("SELECT * FROM command_journal ORDER BY seq"):
        count += 1
        seq = entry["seq"]
        if seq != count or entry["input_chain"] != input_link(previous, seq, entry["raw_input"]):
            differences.append({"kind": "original_input_chain", "seq": seq})
        previous = entry["input_chain"]
        try:
            raw = parse_json(entry["raw_input"])
            result = apply(rebuilt, raw)
            if raw["id"] != entry["command_id"]:
                differences.append({"kind": "original_input_identity", "seq": seq})
            if canonical(result) != entry["outcome"]:
                differences.append({"kind": "archived_outcome", "seq": seq})
        except (ValueError, TypeError):
            differences.append({"kind": "invalid_original_input", "seq": seq})
    head = row(source, "SELECT last_seq, input_chain FROM journal_head WHERE singleton=1")
    if head is None or (head["last_seq"], head["input_chain"]) != (count, previous):
        differences.append({"kind": "original_input_head"})
    return count


def audit(source):
    differences = []
    with transaction(source), closing(connect(":memory:")) as rebuilt:
        initialize(rebuilt)
        count = replay_commands(source, rebuilt, differences)
        expected = set(projection_names(rebuilt))
        actual = set(projection_names(source))
        for name in sorted(expected | actual):
            if name not in expected or name not in actual:
                differences.append({"kind": "projection_table", "table": name})
            else:
                live = snapshot(source, name)
                rebuilt_rows = snapshot(rebuilt, name)
                if name == "write_tickets":
                    # Acknowledgement outcomes come from an independent node database; replay
                    # recomputes every dispatch but cannot re-invent what the node reported.
                    live = [{key: value for key, value in record.items()
                             if key not in ("receipt", "evidence")} for record in live]
                    rebuilt_rows = [{key: value for key, value in record.items()
                                     if key not in ("receipt", "evidence")} for record in rebuilt_rows]
                if rebuilt_rows != live:
                    differences.append({"kind": "business_projection", "table": name})
    return {"verified": not differences, "commands": count, "differences": differences}
