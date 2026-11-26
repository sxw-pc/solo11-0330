"""A systematic stripe with one XOR parity fragment and zero padding."""
from .values import digest, integer, require

MAX_ARTIFACT = 4096


def width(size, data_count):
    return (size + data_count - 1) // data_count


def decode_hex(value):
    require(isinstance(value, str) and len(value) % 2 == 0
            and len(value) <= 2 * MAX_ARTIFACT
            and all(char in "0123456789abcdef" for char in value), "invalid_hex")
    return bytes.fromhex(value)


def sha_identifier(value, field):
    require(isinstance(value, str) and len(value) == 64
            and all(char in "0123456789abcdef" for char in value), "invalid_digest", field=field)
    return value


def xor_fragments(chunks):
    if not chunks or any(len(chunk) != len(chunks[0]) for chunk in chunks):
        raise ValueError("XOR requires at least one equal-width fragment")
    result = bytearray(len(chunks[0]))
    for chunk in chunks:
        for index, value in enumerate(chunk):
            result[index] ^= value
    return bytes(result)


def encode(artifact, data_count):
    integer(len(artifact), "size", 1, MAX_ARTIFACT)
    integer(data_count, "data_count", 2, 8)
    fragment_size = width(len(artifact), data_count)
    padded = artifact.ljust(fragment_size * data_count, bytes(1))
    fragments = [padded[offset:offset + fragment_size]
                 for offset in range(0, len(padded), fragment_size)]
    return fragments + [xor_fragments(fragments)]


def reconstruct(trusted, expected, data_count, size, artifact_digest):
    missing = [index for index in range(data_count + 1) if index not in trusted]
    if len(missing) > 1:
        return {"status": "repair_blocked", "reason": "insufficient_distinct_slots", "missing": missing}
    fragments = dict(trusted)
    repaired = missing[0] if missing else None
    if repaired is not None:
        regenerated = xor_fragments(list(trusted.values()))
        if digest(regenerated) != expected[repaired]:
            return {"status": "repair_blocked", "reason": "reconstructed_digest_mismatch", "missing": missing}
        fragments[repaired] = regenerated
    ordered = [fragments[index] for index in range(data_count + 1)]
    if xor_fragments(ordered[:-1]) != ordered[-1]:
        return {"status": "repair_blocked", "reason": "parity_inconsistent", "missing": missing}
    padded = b"".join(ordered[:-1])
    artifact = padded[:size]
    if any(padded[size:]) or digest(artifact) != artifact_digest:
        return {"status": "repair_blocked", "reason": "artifact_digest_or_padding_mismatch", "missing": missing}
    return {"status": "repair_verified", "repaired_slot": repaired,
            "artifact_digest": digest(artifact), "bytes_hex": artifact.hex()}

