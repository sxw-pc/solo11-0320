"""Physical inventory, exact borrower contracts, and exclusive checkout leases."""
from .state import digest, one, rows
from .validation import choice, integer, text

SCHEMA = """
CREATE TABLE IF NOT EXISTS borrower_contracts (
    contract TEXT PRIMARY KEY, borrower TEXT NOT NULL, authority TEXT NOT NULL, scope TEXT NOT NULL,
    profile TEXT NOT NULL, generation INTEGER NOT NULL, active INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS contract_terms (
    contract TEXT REFERENCES borrower_contracts, generation INTEGER, borrower TEXT NOT NULL,
    authority TEXT NOT NULL, scope TEXT NOT NULL, profile TEXT NOT NULL,
    PRIMARY KEY(contract, generation)
);
CREATE TABLE IF NOT EXISTS physical_connections (
    physical TEXT PRIMARY KEY, reset_agent TEXT NOT NULL, phase TEXT NOT NULL, lease_epoch INTEGER NOT NULL,
    reserved_for TEXT REFERENCES borrower_contracts, reserved_generation INTEGER, predecessor TEXT UNIQUE REFERENCES physical_connections,
    driver_version INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS borrower_leases (
    lease TEXT PRIMARY KEY, physical TEXT NOT NULL REFERENCES physical_connections,
    epoch INTEGER NOT NULL, contract TEXT NOT NULL REFERENCES borrower_contracts, contract_generation INTEGER NOT NULL,
    phase TEXT NOT NULL, UNIQUE(physical, epoch)
);
CREATE UNIQUE INDEX IF NOT EXISTS one_live_lease ON borrower_leases(physical) WHERE phase='active';
CREATE TABLE IF NOT EXISTS affinity_approvals (
    physical TEXT REFERENCES physical_connections, epoch INTEGER, contract TEXT NOT NULL REFERENCES borrower_contracts,
    generation INTEGER NOT NULL, authority TEXT NOT NULL, driver_version INTEGER NOT NULL, approval TEXT NOT NULL,
    PRIMARY KEY(physical, epoch)
);
CREATE TABLE IF NOT EXISTS admissions (
    physical TEXT REFERENCES physical_connections, epoch INTEGER, disposition TEXT NOT NULL,
    evidence TEXT NOT NULL, PRIMARY KEY(physical, epoch, disposition)
);
CREATE TABLE IF NOT EXISTS preparation_tickets (
    ticket TEXT PRIMARY KEY, task TEXT NOT NULL,
    lease TEXT NOT NULL REFERENCES borrower_leases, epoch INTEGER NOT NULL,
    borrower TEXT NOT NULL, authority TEXT NOT NULL,
    physical TEXT NOT NULL REFERENCES physical_connections,
    name TEXT NOT NULL, value TEXT NOT NULL, sequence INTEGER NOT NULL, phase TEXT NOT NULL
);
"""


def preparation_ticket(task, lease, epoch, physical, name, value, sequence):
    """Derive the one-time preparation ticket for one dispatch of a logical task."""
    return digest(["preparation", task, lease, epoch, physical, name, value, sequence])


def store_ticket(db, ticket, task, lease, epoch, borrower, authority, physical, name, value, sequence):
    """Persist a freshly issued outstanding preparation ticket."""
    db.execute("INSERT INTO preparation_tickets VALUES (?,?,?,?,?,?,?,?,?,?,'outstanding')",
               (ticket, task, lease, epoch, borrower, authority, physical, name, value, sequence))


def ticket_state(db, ticket):
    return one(db, "SELECT * FROM preparation_tickets WHERE ticket=?", (text(ticket),))


def physical_state(db, physical):
    return one(db, "SELECT * FROM physical_connections WHERE physical=?", (physical,))


def current_contract(db, contract, borrower, authority, generation):
    for value in (contract, borrower, authority):
        text(value)
    integer(generation, "generation", 1)
    return one(db, """SELECT * FROM borrower_contracts WHERE contract=? AND borrower=?
        AND authority=? AND generation=? AND active=1""", (contract, borrower, authority, generation))


def contract_term(db, contract, generation):
    return one(db, "SELECT * FROM contract_terms WHERE contract=? AND generation=?", (contract, generation))


def grant(db, contract, borrower, authority, scope, profile):
    """Grant a borrower either clean-only or exact-scope affinity permission."""
    for value in (contract, borrower, authority, scope):
        text(value)
    choice(profile, ("clean", "affinity"), "profile")
    if one(db, "SELECT 1 FROM borrower_contracts WHERE contract=?", (contract,)):
        return {"decision": "contract_bound"}
    db.execute("INSERT INTO borrower_contracts VALUES (?,?,?,?,?,1,1)", (contract, borrower, authority, scope, profile))
    db.execute("INSERT INTO contract_terms VALUES (?,1,?,?,?,?)", (contract, borrower, authority, scope, profile))
    return {"decision": "borrower_authorized", "generation": 1}


def rotate(db, contract, borrower, authority, generation, successor, scope, profile):
    """Rotate the scoped contract while keeping active leases releasable by their original owner."""
    current = current_contract(db, contract, borrower, authority, generation)
    text(successor)
    text(scope)
    choice(profile, ("clean", "affinity"), "profile")
    if not current:
        return {"decision": "borrower_fenced"}
    generation += 1
    db.execute("UPDATE borrower_contracts SET borrower=?,scope=?,profile=?,generation=? WHERE contract=?",
               (successor, scope, profile, generation, contract))
    db.execute("INSERT INTO contract_terms VALUES (?,?,?,?,?,?)", (contract, generation, successor, authority, scope, profile))
    return {"decision": "borrower_rotated", "generation": generation}


def register(db, physical, reset_agent):
    """Add a freshly created physical connection to the clean pool."""
    text(physical)
    text(reset_agent)
    if physical_state(db, physical):
        return {"decision": "physical_id_bound"}
    db.execute("INSERT INTO physical_connections VALUES (?,?,'clean',0,NULL,NULL,NULL,0)", (physical, reset_agent))
    db.execute("INSERT INTO admissions VALUES (?,0,'clean',?)", (physical, digest([physical, "new"])))
    return {"decision": "physical_registered", "physical": physical}


def inspect_lease(db, lease, epoch, borrower, authority, *, allow_rotated=False):
    for value in (lease, borrower, authority):
        text(value)
    integer(epoch, "epoch", 1)
    saved = one(db, "SELECT * FROM borrower_leases WHERE lease=? AND epoch=? AND phase='active'", (lease, epoch))
    if not saved:
        return None
    term = contract_term(db, saved["contract"], saved["contract_generation"])
    if (term["borrower"], term["authority"]) != (borrower, authority):
        return None
    if not allow_rotated and not current_contract(db, saved["contract"], borrower, authority, saved["contract_generation"]):
        return None
    return {**saved, "profile": term["profile"], "scope": term["scope"]}


def residue_rows(db, physical):
    return rows(db, "SELECT kind,name,value,scope FROM driver_residue WHERE physical=? ORDER BY kind,name", (physical,))


def checkout(db, physical, lease, contract, borrower, authority, generation):
    """Check out one particular physical connection under current authority."""
    text(physical)
    text(lease)
    term = current_contract(db, contract, borrower, authority, generation)
    if not term:
        return {"decision": "borrower_fenced"}
    item = physical_state(db, physical)
    if not item:
        return {"decision": "physical_unknown"}
    old = one(db, "SELECT * FROM borrower_leases WHERE lease=?", (lease,))
    if old:
        match = (old["physical"], old["contract"], old["contract_generation"], old["phase"]) == (
            physical, contract, generation, "active")
        return {"decision": "checkout_recovered" if match else "lease_id_bound", "epoch": old["epoch"]}
    phase = item["phase"]
    if phase not in ("clean", "affinity"):
        return {"decision": "physical_unavailable", "phase": phase}
    if phase == "affinity" and (item["reserved_for"], item["reserved_generation"]) != (contract, generation):
        return {"decision": "affinity_authority_mismatch"}
    evidence = one(db, "SELECT evidence FROM admissions WHERE physical=? AND epoch=? AND disposition=?",
                   (physical, item["lease_epoch"], phase))
    residue = residue_rows(db, physical)
    if not evidence or ((phase == "clean" and residue) or (phase == "affinity" and any(
            entry["kind"] != "prepared" or entry["scope"] != term["scope"] for entry in residue))):
        return {"decision": "admission_evidence_inconsistent"}
    epoch = item["lease_epoch"] + 1
    db.execute("UPDATE physical_connections SET phase='borrowed',lease_epoch=?,reserved_for=NULL,reserved_generation=NULL WHERE physical=?",
               (epoch, physical))
    db.execute("INSERT INTO borrower_leases VALUES (?,?,?,?,?,'active')", (lease, physical, epoch, contract, generation))
    return {"decision": "affinity_reissued" if phase == "affinity" else "clean_reissued",
            "epoch": epoch, "physical": physical, "retained_statements": [entry["name"] for entry in residue]}


def release(db, lease, epoch, borrower, authority):
    """Fence further operations and move the physical connection to reset custody."""
    saved = inspect_lease(db, lease, epoch, borrower, authority, allow_rotated=True)
    if not saved:
        return {"decision": "lease_fenced"}
    physical = saved["physical"]
    db.execute("UPDATE borrower_leases SET phase='released' WHERE lease=?", (lease,))
    db.execute("UPDATE physical_connections SET phase='released' WHERE physical=?", (physical,))
    return {"decision": "reset_custody_transferred", "physical": physical, "epoch": epoch}


def approve_affinity(db, lease, epoch, borrower, authority):
    """Authorize retaining prepared statements for the exact released borrower term."""
    text(lease)
    integer(epoch, "epoch", 1)
    saved = one(db, "SELECT * FROM borrower_leases WHERE lease=? AND epoch=? AND phase='released'", (lease, epoch))
    if not saved:
        return {"decision": "affinity_approval_lease_missing"}
    term = current_contract(db, saved["contract"], borrower, authority, saved["contract_generation"])
    if not term or term["profile"] != "affinity":
        return {"decision": "affinity_contract_fenced"}
    connection = physical_state(db, saved["physical"])
    if connection["lease_epoch"] != epoch or connection["phase"] != "released":
        return {"decision": "affinity_approval_too_late"}
    version = connection["driver_version"]
    proof = digest([lease, epoch, authority, term["generation"], version, term["scope"]])
    db.execute("INSERT OR IGNORE INTO affinity_approvals VALUES (?,?,?,?,?,?,?)",
               (saved["physical"], epoch, term["contract"], term["generation"], authority, version, proof))
    return {"decision": "affinity_approved", "approval": proof}


def inventory(db, physical):
    """Inspect the persisted disposition and actual modeled driver residue."""
    item = physical_state(db, text(physical))
    if not item:
        return {"decision": "physical_unknown"}
    return {"decision": "physical_inspected", "connection": item, "residue": residue_rows(db, physical)}


COMMANDS = {"grant-borrower": grant, "rotate-borrower": rotate, "register": register, "checkout": checkout,
            "release": release, "inventory": inventory, "approve-affinity": approve_affinity}
