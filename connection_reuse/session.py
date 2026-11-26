"""Borrower operations, actual driver residue, and per-operation taint observations."""
from .pool import inspect_lease, physical_state, residue_rows
from .state import digest, one, rows
from .validation import choice, integer, text

SCHEMA = """
CREATE TABLE IF NOT EXISTS driver_residue (
    physical TEXT REFERENCES physical_connections, kind TEXT, name TEXT, value TEXT NOT NULL,
    scope TEXT NOT NULL, PRIMARY KEY(physical, kind, name)
);
CREATE TABLE IF NOT EXISTS operations (
    operation TEXT PRIMARY KEY, lease TEXT NOT NULL REFERENCES borrower_leases, physical TEXT NOT NULL REFERENCES physical_connections,
    driver_version INTEGER NOT NULL, action TEXT NOT NULL, name TEXT NOT NULL, status TEXT NOT NULL,
    fingerprint TEXT NOT NULL, UNIQUE(physical, driver_version)
);
CREATE TABLE IF NOT EXISTS taint_entries (
    physical TEXT REFERENCES physical_connections, driver_version INTEGER, kind TEXT NOT NULL, name TEXT NOT NULL,
    effect TEXT NOT NULL, confidence TEXT NOT NULL,
    PRIMARY KEY(physical, driver_version), FOREIGN KEY(physical, driver_version) REFERENCES operations(physical, driver_version)
);
"""

ACTIONS = {
    "begin": ("transaction", "set"),
    "rollback": ("transaction", "clear"),
    "set-context": ("context", "set"),
    "clear-context": ("context", "clear"),
    "prepare": ("prepared", "set"),
    "deallocate": ("prepared", "clear"),
}


def operate(db, lease, epoch, borrower, authority, operation, action, name, value="", reply="observed"):
    """Execute a modeled driver operation and record observed or interrupted taint."""
    text(operation)
    text(name)
    if not isinstance(value, str):
        raise ValueError("value must be a string")
    choice(action, ACTIONS, "action")
    choice(reply, ("observed", "lost-after-apply"), "reply")
    saved = inspect_lease(db, lease, epoch, borrower, authority)
    if not saved:
        return {"decision": "lease_fenced"}
    physical = saved["physical"]
    kind, effect = ACTIONS[action]
    if kind == "transaction" and name != "transaction":
        raise ValueError("transaction operations use name=transaction")
    fingerprint = digest([lease, epoch, operation, action, name, value, reply])
    prior = one(db, "SELECT * FROM operations WHERE operation=?", (operation,))
    if prior:
        if prior["fingerprint"] != fingerprint:
            return {"decision": "operation_id_bound"}
        return {"decision": "operation_recovered", "status": prior["status"], "driver_version": prior["driver_version"]}
    transaction = one(db, "SELECT 1 FROM driver_residue WHERE physical=? AND kind='transaction'", (physical,))
    if action == "begin" and transaction:
        return {"decision": "transaction_already_open"}
    if action == "rollback" and not transaction:
        return {"decision": "transaction_not_open"}
    version = physical_state(db, physical)["driver_version"] + 1
    if effect == "set":
        db.execute("INSERT INTO driver_residue VALUES (?,?,?,?,?) ON CONFLICT(physical,kind,name) DO UPDATE "
                   "SET value=excluded.value,scope=excluded.scope", (physical, kind, name, value, saved["scope"]))
    else:
        db.execute("DELETE FROM driver_residue WHERE physical=? AND kind=? AND name=?", (physical, kind, name))
    observed = reply == "observed"
    status = "observed" if observed else "unconfirmed"
    db.execute("UPDATE physical_connections SET driver_version=? WHERE physical=?", (version, physical))
    db.execute("INSERT INTO operations VALUES (?,?,?,?,?,?,?,?)",
               (operation, lease, physical, version, action, name, status, fingerprint))
    db.execute("INSERT INTO taint_entries VALUES (?,?,?,?,?,?)",
               (physical, version, kind, name, effect if observed else "unknown", status))
    return {"decision": "operation_observed" if observed else "operation_reply_lost",
            "driver_version": version, "kind": kind, "effect": effect if observed else "unknown"}


def session_lookup(db, lease, epoch, borrower, authority, kind, name):
    """Read scoped context or use a prepared handle under the live lease."""
    text(name)
    choice(kind, ("context", "prepared"), "kind")
    saved = inspect_lease(db, lease, epoch, borrower, authority)
    if not saved:
        return {"decision": "lease_fenced"}
    evidence = one(db, "SELECT value,scope FROM driver_residue WHERE physical=? AND kind=? AND name=?",
                   (saved["physical"], kind, name))
    if not evidence:
        return {"decision": "session_residue_absent"}
    if evidence["scope"] != saved["scope"]:
        return {"decision": "session_residue_scope_mismatch"}
    return {"decision": "prepared_handle_usable" if kind == "prepared" else "context_visible",
            "value": evidence["value"], "name": name}


def ledger(db, physical, after=0):
    """Show original driver operations and per-operation taint confidence."""
    integer(after, "after")
    if not physical_state(db, text(physical)):
        return {"decision": "physical_unknown"}
    entries = rows(db, """SELECT op.operation,op.action,op.status,t.driver_version,t.kind,t.name,t.effect,t.confidence
        FROM taint_entries t JOIN operations op USING(physical,driver_version)
        WHERE t.physical=? AND t.driver_version>? ORDER BY t.driver_version""", (physical, after))
    return {"decision": "taint_history_available", "entries": entries}


def observation(db, physical):
    item = physical_state(db, physical)
    return digest([physical, item["lease_epoch"], item["driver_version"], residue_rows(db, physical)])


COMMANDS = {"operate": operate, "taint-ledger": ledger, "session-lookup": session_lookup}
