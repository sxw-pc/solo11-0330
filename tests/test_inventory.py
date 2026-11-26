from tests.chunks import ChunkScenario


class InventoryTests(ChunkScenario):
    def test_manifest_revision_and_duplicate_placement(self):
        self.assertEqual(self.register(2)["status"], "manifest_generation_gap")
        broken = self.contract()
        broken["slots"][1]["node"] = broken["slots"][0]["node"]
        self.assertEqual(self.run_action("manifest.register", **broken)["status"], "duplicate_failure_domain")
        self.assertEqual(self.projection("stripe_generations"), [])
        self.assertEqual(self.register()["status"], "manifest_registered")
        self.assertEqual(self.register()["status"], "manifest_already_registered")
        self.assertEqual(self.register(size=6)["status"], "immutable_manifest_conflict")
        self.assertEqual(self.register(2)["status"], "manifest_registered")
        self.assertEqual(len(self.projection("stripe_slots")), 8)
        self.replay_ok()

    def test_source_and_observation_order(self):
        self.register()
        self.assertEqual(self.observe(1, node="node-0")["status"], "foreign_fragment_source")
        self.assertEqual(self.observe(1, 2)["next_sequence"], 1)
        self.assertEqual(self.observe(1, bytes_hex=None)["status"], "observation_recorded")
        self.assertEqual(self.observe(1, bytes_hex=None)["status"], "observation_repeated")
        self.assertEqual(self.observe(1)["status"], "observation_conflict")
        self.assertEqual(self.observe(1, 2, bytes_hex="x1")["status"], "invalid_hex")
        self.assertEqual(self.observe(1, 2)["status"], "observation_recorded")
        self.assertEqual([r["sequence"] for r in self.projection("fragment_observations")], [1, 2])
        self.replay_ok()

    def test_capture_records_missing_width_and_digest_by_node(self):
        self.register()
        self.observe(0, bytes_hex=None)
        self.observe(1, bytes_hex="")
        self.observe(2, bytes_hex="ffffff")
        result = self.capture("first")
        self.assertEqual(result["status"], "capture_partial")
        self.assertEqual({r["node"]: r["finding"] for r in result["faults"]}, {
            "node-0": "reported_missing", "node-1": "wrong_width", "node-2": "digest_mismatch",
            "node-3": "unobserved"})
        self.observe(0, 2)
        self.assertEqual(self.capture("first")["fingerprint"], result["fingerprint"])
        self.assertEqual(self.capture("next")["trusted_slots"], 1)
        self.assertNotEqual(self.capture("next")["fingerprint"], result["fingerprint"])
        self.replay_ok()

    def test_identical_bytes_on_distinct_slots_can_be_valid(self):
        self.artifact = b"aaaaaaaaa"
        self.register()
        observations = [self.observe(index) for index in range(3)]
        self.assertTrue(all(item["status"] == "observation_recorded" for item in observations))
        self.assertEqual(self.capture("equal")["trusted_slots"], 3)
        outcome = self.run_action("repair.attempt", capture="equal")
        self.assertEqual(outcome["repaired_slot"], 3)
        self.assertEqual(outcome["bytes_hex"], self.artifact.hex())
        self.replay_ok()
