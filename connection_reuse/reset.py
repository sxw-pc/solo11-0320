"""Recoverable reset tickets, ordered driver receipts, and physical readmission."""
import json

from .pool import contract_term, current_contract, physical_state, residue_rows
from .session import observation
from .state import digest, encode, one, rows
from .validation import choice, integer, text

SCHEMA = """
CREATE TABLE IF NOT EXISTS reset_jobs (
    job TEXT PRIMARY KEY, physical TEXT NOT NULL REFERENCES physical_connections, epoch INTEGER NOT NULL,
    driver_version INTEGER NOT NULL, profile TEXT NOT NULL, contract TEXT REFERENCES borrower_contracts,
    contract_generation INTEGER, phase TEXT NOT NULL, plan TEXT NOT NULL, start_image TEXT NOT NULL, seal TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS one_reset_per_connection ON reset_jobs(physical) WHERE phase='started';
CREATE TABLE IF NOT EXISTS reset_receipts (
    job TEXT REFERENCES reset_jobs, position INTEGER, step TEXT NOT NULL, before_image TEXT NOT NULL,
    after_image TEXT NOT NULL, receipt TEXT NOT NULL, PRIMARY KEY(job, position)
);
CREATE TABLE IF NOT EXISTS quarantines (
    physical TEXT PRIMARY KEY REFERENCES physical_connections, epoch INTEGER NOT NULL,
    reason TEXT NOT NULL, observation TEXT NOT NULL
);
"""


def authorize_agent(db, physical, agent):
    item = physical_state(db, text(physical))
    return item if item and item["reset_agent"] == text(agent) else None


def leased_scope(db, physical, epoch):
    lease = one(db, "SELECT contract,contract_generation FROM borrower_leases WHERE physical=? AND epoch=?", (physical, epoch))
    return contract_term(db, lease["contract"], lease["contract_generation"])


def plan_reset(db, physical, epoch, agent, job, profile):
    """Freeze a driver version and choose clean reset or exact-authority affinity proof."""
    integer(epoch, "epoch", 1)
    text(job)
    choice(profile, ("clean", "affinity"), "profile")
    item = authorize_agent(db, physical, agent)
    if not item or item["lease_epoch"] != epoch:
        return {"decision": "reset_agent_fenced"}
    prior = one(db, "SELECT * FROM reset_jobs WHERE job=?", (job,))
    if prior:
        if (prior["physical"], prior["epoch"], prior["profile"]) != (physical, epoch, profile):
            return {"decision": "reset_job_bound"}
        return {"decision": "reset_job_recovered", "seal": prior["seal"], "phase": prior["phase"]}
    if item["phase"] not in ("released", "affinity"):
        return {"decision": "physical_not_resettable", "phase": item["phase"]}
    if item["phase"] == "affinity" and profile != "clean":
        return {"decision": "affinity_already_reserved"}
    term = leased_scope(db, physical, epoch)
    if profile == "affinity":
        if term["profile"] != "affinity" or not current_contract(
                db, term["contract"], term["borrower"], term["authority"], term["generation"]):
            return {"decision": "affinity_contract_fenced"}
        approval = one(db, """SELECT approval FROM affinity_approvals WHERE physical=? AND epoch=?
            AND contract=? AND generation=? AND authority=? AND driver_version=?""",
                       (physical, epoch, term["contract"], term["generation"], term["authority"], item["driver_version"]))
        if not approval:
            return {"decision": "affinity_approval_required"}
        after = one(db, """SELECT MAX(driver_version) AS proved FROM reset_jobs
            WHERE physical=? AND phase='admitted'""", (physical,))["proved"] or 0
        uncertain = one(db, "SELECT 1 FROM taint_entries WHERE physical=? AND driver_version>? AND confidence='unconfirmed'",
                        (physical, after))
        if uncertain:
            return {"decision": "affinity_taint_uncertain"}
    steps = ["rollback", "clear-context", "deallocate" if profile == "clean" else "verify-affinity", "probe"]
    version = item["driver_version"]
    start_image = observation(db, physical)
    seal = digest([job, physical, epoch, version, profile, term["contract"], term["generation"], steps, start_image])
    db.execute("INSERT INTO reset_jobs VALUES (?,?,?,?,?,?,?,'started',?,?,?)",
               (job, physical, epoch, version, profile, term["contract"], term["generation"], encode(steps), start_image, seal))
    db.execute("UPDATE physical_connections SET phase='resetting',reserved_for=NULL,reserved_generation=NULL WHERE physical=?", (physical,))
    return {"decision": "reset_planned", "seal": seal, "steps": steps}


def active_job(db, job, agent, seal):
    row = one(db, "SELECT * FROM reset_jobs WHERE job=? AND seal=?", (text(job), text(seal)))
    if not row:
        return None
    item = authorize_agent(db, row["physical"], agent)
    if not item or item["lease_epoch"] != row["epoch"] or item["driver_version"] != row["driver_version"]:
        return None
    return row


def apply_step(db, job, agent, seal, step):
    """Apply the next reset step and durably save its before and after evidence."""
    text(step)
    row = active_job(db, job, agent, seal)
    if not row or row["phase"] not in ("started", "admitted"):
        return {"decision": "reset_job_fenced"}
    saved = one(db, "SELECT receipt FROM reset_receipts WHERE job=? AND step=?", (job, step))
    if saved:
        return {"decision": "reset_step_recovered", **saved}
    if row["phase"] != "started":
        return {"decision": "reset_job_fenced"}
    completed = one(db, "SELECT COUNT(*) AS count FROM reset_receipts WHERE job=?", (job,))["count"]
    steps = json.loads(row["plan"])
    if completed >= len(steps) or steps[completed] != step:
        return {"decision": "reset_step_out_of_order", "next": steps[completed] if completed < len(steps) else None}
    physical = row["physical"]
    before = observation(db, physical)
    anchor = row["start_image"] if completed == 0 else one(db, """
        SELECT after_image FROM reset_receipts WHERE job=? AND position=?""", (job, completed - 1))["after_image"]
    if anchor != before:
        return {"decision": "reset_evidence_inconsistent"}
    removals = {"rollback": "transaction", "clear-context": "context", "deallocate": "prepared"}
    if step in removals:
        db.execute("DELETE FROM driver_residue WHERE physical=? AND kind=?", (physical, removals[step]))
    if step in ("probe", "verify-affinity") and not residue_allowed(db, row):
        return {"decision": "reset_probe_failed", "observation": before}
    after = observation(db, physical)
    receipt = digest([job, seal, completed, step, before, after])
    db.execute("INSERT INTO reset_receipts VALUES (?,?,?,?,?,?)", (job, completed, step, before, after, receipt))
    return {"decision": "reset_step_receipted", "receipt": receipt, "after": after}


def residue_allowed(db, row):
    remainder = residue_rows(db, row["physical"])
    if row["profile"] == "clean":
        return not remainder
    term = contract_term(db, row["contract"], row["contract_generation"])
    return all(item["kind"] == "prepared" and item["scope"] == term["scope"] for item in remainder)


def complete(db, job, agent, seal, receipt):
    """Readmit only after verifying the exact ordered proof against actual residue."""
    text(receipt)
    row = active_job(db, job, agent, seal)
    if not row or row["phase"] not in ("started", "admitted"):
        return {"decision": "reset_job_fenced"}
    proofs = rows(db, "SELECT * FROM reset_receipts WHERE job=? ORDER BY position", (job,))
    steps = json.loads(row["plan"])
    if [proof["step"] for proof in proofs] != steps:
        return {"decision": "reset_evidence_incomplete", "completed": len(proofs)}
    if proofs[0]["before_image"] != row["start_image"]:
        return {"decision": "reset_evidence_inconsistent"}
    if proofs[-1]["receipt"] != receipt:
        return {"decision": "reset_receipt_mismatch"}
    for index, proof in enumerate(proofs):
        expected = digest([job, seal, index, proof["step"], proof["before_image"], proof["after_image"]])
        if proof["position"] != index or proof["receipt"] != expected or (
                index and proofs[index - 1]["after_image"] != proof["before_image"]):
            return {"decision": "reset_evidence_inconsistent"}
    physical = row["physical"]
    if proofs[-1]["after_image"] != observation(db, physical) or not residue_allowed(db, row):
        return {"decision": "reset_evidence_inconsistent"}
    if row["phase"] == "admitted":
        return {"decision": "admission_already_recorded", "profile": row["profile"]}
    profile = row["profile"]
    reservation = (None, None)
    if profile == "affinity":
        term = contract_term(db, row["contract"], row["contract_generation"])
        if not current_contract(db, term["contract"], term["borrower"], term["authority"], term["generation"]):
            return {"decision": "affinity_contract_fenced"}
        reservation = (row["contract"], row["contract_generation"])
    db.execute("UPDATE reset_jobs SET phase='admitted' WHERE job=?", (job,))
    db.execute("UPDATE physical_connections SET phase=?,reserved_for=?,reserved_generation=? WHERE physical=?",
               (profile, *reservation, physical))
    db.execute("INSERT INTO admissions VALUES (?,?,?,?)", (physical, row["epoch"], profile, receipt))
    return {"decision": f"{profile}_readmitted", "physical": physical, "receipt": receipt}


def escalate(db, job, agent, seal, clean_job):
    """Supersede an unfinished affinity reset with a fresh all-clear proof."""
    text(clean_job)
    row = active_job(db, job, agent, seal)
    if not row or row["profile"] != "affinity" or row["phase"] != "started":
        return {"decision": "affinity_reset_not_supersedable"}
    if one(db, "SELECT 1 FROM reset_jobs WHERE job=?", (clean_job,)):
        return {"decision": "reset_job_bound"}
    db.execute("UPDATE reset_jobs SET phase='superseded' WHERE job=?", (job,))
    db.execute("UPDATE physical_connections SET phase='released' WHERE physical=?", (row["physical"],))
    planned = plan_reset(db, row["physical"], row["epoch"], agent, clean_job, "clean")
    return {**planned, "decision": "clean_reset_superseded_affinity"}


def contain_orphan(db, physical, lease, epoch, agent, reason):
    """Explicitly abandon an exact unreturned lease under physical reset authority."""
    text(lease)
    text(reason)
    integer(epoch, "epoch", 1)
    item = authorize_agent(db, physical, agent)
    if not item or item["lease_epoch"] != epoch:
        return {"decision": "reset_agent_fenced"}
    target = one(db, "SELECT phase FROM borrower_leases WHERE lease=? AND physical=? AND epoch=?", (lease, physical, epoch))
    if target and target["phase"] == "abandoned":
        return {"decision": "orphan_already_contained"}
    if not target or target["phase"] != "active" or item["phase"] != "borrowed":
        return {"decision": "orphan_lease_mismatch"}
    db.execute("UPDATE borrower_leases SET phase='abandoned' WHERE lease=?", (lease,))
    db.execute("UPDATE physical_connections SET phase='released' WHERE physical=?", (physical,))
    return quarantine(db, physical, epoch, agent, reason)


def progress(db, job, agent, seal):
    """Recover the exact step receipts written before a process interruption."""
    row = active_job(db, job, agent, seal)
    if not row:
        return {"decision": "reset_job_fenced"}
    proofs = rows(db, "SELECT step,receipt FROM reset_receipts WHERE job=? ORDER BY position", (job,))
    return {"decision": "reset_progress_recovered", "phase": row["phase"], "proofs": proofs}


def quarantine(db, physical, epoch, agent, reason):
    """Contain an unresolved released or resetting connection and invalidate its reset job."""
    integer(epoch, "epoch", 1)
    text(reason)
    item = authorize_agent(db, physical, agent)
    if not item or item["lease_epoch"] != epoch:
        return {"decision": "reset_agent_fenced"}
    saved = one(db, "SELECT reason FROM quarantines WHERE physical=?", (physical,))
    if saved:
        return {"decision": "quarantine_already_recorded", **saved}
    if item["phase"] not in ("released", "resetting", "affinity"):
        return {"decision": "physical_not_containable"}
    db.execute("UPDATE reset_jobs SET phase='quarantined' WHERE physical=? AND phase='started'", (physical,))
    db.execute("UPDATE physical_connections SET phase='quarantined',reserved_for=NULL,reserved_generation=NULL WHERE physical=?", (physical,))
    db.execute("INSERT INTO quarantines VALUES (?,?,?,?)", (physical, epoch, reason, observation(db, physical)))
    return {"decision": "physical_quarantined", "reason": reason}


def replace(db, physical, replacement, agent):
    """Replace a quarantined physical identity while preserving its forensic residue."""
    text(replacement)
    item = authorize_agent(db, physical, agent)
    if not item or item["phase"] not in ("quarantined", "replaced"):
        return {"decision": "replacement_not_authorized"}
    successor = one(db, "SELECT physical FROM physical_connections WHERE predecessor=?", (physical,))
    if successor:
        return {"decision": "replacement_recovered" if successor["physical"] == replacement else "replacement_already_bound", **successor}
    if physical_state(db, replacement):
        return {"decision": "physical_id_bound"}
    db.execute("INSERT INTO physical_connections VALUES (?,?,'clean',0,NULL,NULL,?,0)", (replacement, agent, physical))
    db.execute("INSERT INTO admissions VALUES (?,0,'clean',?)", (replacement, digest([physical, replacement, "replacement"])))
    db.execute("UPDATE physical_connections SET phase='replaced' WHERE physical=?", (physical,))
    return {"decision": "replacement_registered", "physical": replacement}


COMMANDS = {"plan-reset": plan_reset, "reset-step": apply_step, "admit": complete, "reset-progress": progress,
            "quarantine": quarantine, "replace": replace, "escalate-clean": escalate, "contain-orphan": contain_orphan}
