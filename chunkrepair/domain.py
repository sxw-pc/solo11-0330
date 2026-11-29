"""Public raw-command routes for three independent subsystems."""
from . import findings, inventory, publication, repair

ACTIONS = {
    "manifest.register": inventory.register,
    "fragment.observe": inventory.observe,
    "inventory.capture": findings.pin,
    "repair.attempt": repair.attempt,
    "writeback.counterparty": inventory.counterparty,
    "writeback.issue": repair.issue,
    "writeback.deliver": repair.begin,
    "writeback.acknowledge": repair.acknowledge,
    "writeback.dispatch": repair.dispatch,
    "writeback.reserve": repair.reserve_ticket,
    "writeback.replacement": repair.replacement,
    "writeback.supersede": repair.confirm_superseded,
    "writeback.verify": repair.verify,
    "writeback.verified": repair.verify_record,
    "publication.grant": publication.grant,
    "publication.revoke": publication.revoke,
    "publication.publish": publication.publish,
}
