from chunkrepair.coding import encode
from chunkrepair.values import digest
from tests.support import Scenario


class ChunkScenario(Scenario):
    stripe = "volume-A"
    artifact = b"seven!!"
    data_count = 3

    def contract(self, generation=1, artifact=None):
        artifact = self.artifact if artifact is None else artifact
        pieces = encode(artifact, self.data_count)
        return {"stripe": self.stripe, "generation": generation, "data_count": self.data_count,
                "size": len(artifact), "artifact_digest": digest(artifact),
                "slots": [{"index": index, "node": f"node-{index}", "digest": digest(piece)}
                          for index, piece in enumerate(pieces)]}

    def register(self, generation=1, **updates):
        contract = self.contract(generation)
        contract.update(updates)
        return self.run_action("manifest.register", **contract)

    def observe(self, index, sequence=1, generation=1, **updates):
        args = {"stripe": self.stripe, "generation": generation, "index": index,
                "sequence": sequence, "node": f"node-{index}",
                "bytes_hex": encode(self.artifact, self.data_count)[index].hex()}
        args.update(updates)
        return self.run_action("fragment.observe", **args)

    def capture(self, name, generation=1):
        return self.run_action("inventory.capture", capture=name, stripe=self.stripe, generation=generation)

    def grant(self, purpose, generation=1, **updates):
        args = {"grant_id": f"{purpose}-grant", "principal": f"{purpose}-holder", "purpose": purpose,
                "stripe": self.stripe, "generation": generation}
        args.update(updates)
        return self.run_action("publication.grant", **args)

    def publish(self, purpose, capture, **updates):
        args = {"publication": f"{purpose}-{capture}", "grant_id": f"{purpose}-grant",
                "principal": f"{purpose}-holder", "purpose": purpose, "capture": capture}
        args.update(updates)
        return self.run_action("publication.publish", **args)
