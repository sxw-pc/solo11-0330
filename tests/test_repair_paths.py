from chunkrepair.values import digest
from tests.chunks import ChunkScenario


class RepairPaths(ChunkScenario):
    def test_diagnostic_precedes_repair_after_second_fragment_recovers(self):
        self.register()
        self.grant("artifact")
        self.grant("diagnostic")
        self.observe(0)
        self.observe(1, bytes_hex="ffffff")
        self.observe(2, bytes_hex=None)
        self.observe(3)
        partial = self.capture("outage")
        blocked = self.assert_status("repair_blocked", "repair.attempt", capture="outage")
        self.assertEqual(blocked["missing"], [1, 2])
        self.assertEqual(self.publish("artifact", "outage")["status"], "artifact_proof_unavailable")
        diagnosis = self.publish("diagnostic", "outage")
        self.assertEqual(diagnosis["input_fingerprint"], partial["fingerprint"])
        self.assertNotIn("bytes_hex", diagnosis)
        self.assertEqual(diagnosis["locations"][1]["finding"], "digest_mismatch")
        self.observe(2, sequence=2)
        self.assertEqual(self.capture("restored")["trusted_slots"], 3)
        repaired = self.assert_status("repair_verified", "repair.attempt", capture="restored")
        self.assertEqual(repaired["repaired_slot"], 1)
        release = self.publish("artifact", "restored")
        self.assertEqual(bytes.fromhex(release["bytes_hex"]), self.artifact)
        self.assertEqual(release["artifact_digest"], digest(self.artifact))
        self.assertEqual(self.run_action("repair.attempt", capture="outage"), blocked)
        self.replay_ok()

    def test_valid_fragment_digests_can_still_prove_a_bad_parity_contract(self):
        contract = self.contract()
        bogus = bytes.fromhex("fefefe")
        contract["slots"][3]["digest"] = digest(bogus)
        self.assert_status("manifest_registered", "manifest.register", **contract)
        for index in range(3):
            self.observe(index)
        self.observe(3, bytes_hex=bogus.hex())
        self.assertEqual(self.capture("bad-parity")["trusted_slots"], 4)
        blocked = self.assert_status("repair_blocked", "repair.attempt", capture="bad-parity")
        self.assertEqual(blocked["reason"], "parity_inconsistent")
        self.observe(1, 2, bytes_hex=None)
        self.capture("bad-parity-with-erasure")
        missing = self.assert_status("repair_blocked", "repair.attempt", capture="bad-parity-with-erasure")
        self.assertEqual(missing["reason"], "reconstructed_digest_mismatch")
        self.register(2)
        for index in range(3):
            self.observe(index, generation=2)
        self.capture("new-contract", generation=2)
        self.assert_status("repair_verified", "repair.attempt", capture="new-contract")
        self.grant("artifact", generation=2)
        self.assertEqual(self.publish("artifact", "bad-parity")["status"], "publication_not_authorized")
        self.assertEqual(self.publish("artifact", "new-contract")["generation"], 2)
        self.replay_ok()

    def test_exact_authorities_build_distinct_records_from_one_capture(self):
        self.register()
        for index in (0, 2, 3):
            self.observe(index)
        pin = self.capture("same")
        self.assert_status("repair_verified", "repair.attempt", capture="same")
        self.grant("diagnostic")
        self.assertEqual(self.publish("artifact", "same", grant_id="diagnostic-grant",
                                      principal="diagnostic-holder")["status"], "publication_not_authorized")
        self.grant("artifact")
        diagnosis = self.publish("diagnostic", "same")
        release = self.publish("artifact", "same")
        self.assertEqual(diagnosis["input_fingerprint"], pin["fingerprint"])
        self.assertEqual(release["input_fingerprint"], pin["fingerprint"])
        self.assertNotIn("locations", release)
        self.assertNotIn("artifact_digest", diagnosis)
        self.assertNotEqual(release["proof_digest"], diagnosis["proof_digest"])
        self.assert_status("grant_revoked", "publication.revoke", grant_id="artifact-grant")
        self.assertEqual(self.publish("artifact", "same", publication="second")["status"],
                         "publication_not_authorized")
        self.grant("artifact", grant_id="replacement")
        self.assertEqual(self.publish("artifact", "same", publication="second", grant_id="replacement")["status"],
                         "artifact_published")
        self.assertEqual(len(self.projection("published_artifacts")), 2)
        self.assertEqual(len(self.projection("published_diagnostics")), 1)
        self.replay_ok()

    def test_wrong_artifact_hash_blocks_a_consistent_stripe(self):
        self.register(artifact_digest=digest(b"unexpected"))
        for index in range(4):
            self.observe(index)
        self.assertEqual(self.capture("consistent")["status"], "capture_has_quorum")
        outcome = self.assert_status("repair_blocked", "repair.attempt", capture="consistent")
        self.assertEqual(outcome["reason"], "artifact_digest_or_padding_mismatch")
        self.replay_ok()
