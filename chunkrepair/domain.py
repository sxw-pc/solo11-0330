"""Public raw-command routes for three independent subsystems."""
from . import findings, inventory, publication, repair

ACTIONS = {
    "manifest.register": inventory.register,
    "fragment.observe": inventory.observe,
    "inventory.capture": findings.pin,
    "repair.attempt": repair.attempt,
    "publication.grant": publication.grant,
    "publication.revoke": publication.revoke,
    "publication.publish": publication.publish,
}
