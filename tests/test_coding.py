from itertools import combinations
from unittest import TestCase

from chunkrepair.coding import encode, reconstruct, width, xor_fragments
from chunkrepair.values import digest


class CodingTests(TestCase):
    def test_every_single_erasure_round_trips_multiple_stripe_widths(self):
        for data_count in range(2, 9):
            for length in (1, data_count - 1, data_count, data_count + 1, 29):
                artifact = bytes((index * 31 + 9) % 256 for index in range(length))
                chunks = encode(artifact, data_count)
                self.assertTrue(all(len(chunk) == width(length, data_count) for chunk in chunks))
                expected = dict(enumerate(map(digest, chunks)))
                for missing in range(data_count + 1):
                    with self.subTest(data_count=data_count, length=length, missing=missing):
                        present = {i: chunk for i, chunk in enumerate(chunks) if i != missing}
                        outcome = reconstruct(present, expected, data_count, length, digest(artifact))
                        self.assertEqual(outcome["status"], "repair_verified")
                        self.assertEqual(outcome["bytes_hex"], artifact.hex())
                        self.assertEqual(outcome["repaired_slot"], missing)

    def test_all_two_fragment_erasure_pairs_are_beyond_xor_budget(self):
        artifact = bytes(range(15))
        count = 5
        chunks = encode(artifact, count)
        expected = dict(enumerate(map(digest, chunks)))
        for missing in combinations(range(count + 1), 2):
            with self.subTest(missing=missing):
                present = {i: chunk for i, chunk in enumerate(chunks) if i not in missing}
                outcome = reconstruct(present, expected, count, len(artifact), digest(artifact))
                self.assertEqual(outcome["reason"], "insufficient_distinct_slots")
                self.assertEqual(outcome["missing"], list(missing))

    def test_valid_per_slot_digests_do_not_imply_valid_padding(self):
        chunks = [b"ab", b"c!", xor_fragments([b"ab", b"c!"])]
        expected = dict(enumerate(map(digest, chunks)))
        outcome = reconstruct(dict(enumerate(chunks)), expected, 2, 3, digest(b"abc"))
        self.assertEqual(outcome["reason"], "artifact_digest_or_padding_mismatch")

    def test_xor_matches_known_binary_parity(self):
        self.assertEqual(xor_fragments([bytes.fromhex("1101"), bytes.fromhex("0103")]), bytes.fromhex("1002"))
        for invalid in ([], [b"a", b"ab"]):
            with self.assertRaises(ValueError):
                xor_fragments(invalid)
