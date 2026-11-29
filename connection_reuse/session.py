"""Borrower operations, actual driver residue, and per-operation taint observations."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys

from .pool import (inspect_lease, physical_state, preparation_ticket, residue_rows,
                   store_ticket, ticket_state)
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
CREATE TABLE IF NOT EXISTS logical_tasks (
    task TEXT PRIMARY KEY, name TEXT NOT NULL, value TEXT NOT NULL,
    lease TEXT NOT NULL REFERENCES borrower_leases, epoch INTEGER NOT NULL,
    borrower TEXT NOT NULL, authority TEXT NOT NULL,
    contract TEXT NOT NULL, contract_generation INTEGER NOT NULL,
    physical TEXT NOT NULL REFERENCES physical_connections,
    ticket TEXT NOT NULL, sequence INTEGER NOT NULL, phase TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS one_pending_preparation ON logical_tasks(physical, name) WHERE phase='pending';
CREATE TABLE IF NOT EXISTS task_receipts (
    task TEXT PRIMARY KEY REFERENCES logical_tasks,
    ticket TEXT NOT NULL, physical TEXT NOT NULL, serial INTEGER NOT NULL,
    value_digest TEXT NOT NULL, receipt TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS dispatch_intents (
    ticket TEXT PRIMARY KEY, task TEXT NOT NULL,
    lease TEXT NOT NULL, epoch INTEGER NOT NULL,
    physical TEXT NOT NULL REFERENCES physical_connections,
    name TEXT NOT NULL, value TEXT NOT NULL, phase TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS one_pending_dispatch ON dispatch_intents(task) WHERE phase='pending';
CREATE TABLE IF NOT EXISTS physical_attempts (
    physical TEXT NOT NULL REFERENCES physical_connections, serial INTEGER NOT NULL,
    ticket TEXT NOT NULL UNIQUE, task TEXT NOT NULL, name TEXT NOT NULL,
    value_digest TEXT NOT NULL, path TEXT NOT NULL, reply TEXT NOT NULL,
    PRIMARY KEY(physical, serial)
);
CREATE TABLE IF NOT EXISTS preparation_confirmations (
    task TEXT PRIMARY KEY, ticket TEXT NOT NULL UNIQUE,
    physical TEXT NOT NULL, serial INTEGER NOT NULL,
    value_digest TEXT NOT NULL, receipt TEXT NOT NULL,
    UNIQUE(physical, serial),
    FOREIGN KEY(physical, serial) REFERENCES physical_attempts(physical, serial)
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


def plan_preparation(db, task, lease, epoch, borrower, authority, name, value):
    """Open a logical report-preparation task bound to the live lease and its physical."""
    text(task, "task")
    text(name, "name")
    text(value, "value")
    saved = inspect_lease(db, lease, epoch, borrower, authority)
    if not saved:
        return {"decision": "lease_fenced"}
    prior = one(db, "SELECT * FROM logical_tasks WHERE task=?", (task,))
    if prior:
        same = (prior["lease"], prior["epoch"], prior["borrower"], prior["authority"],
                prior["name"], prior["value"], prior["phase"]) == (
                lease, epoch, borrower, authority, name, value, "pending")
        return {"decision": "preparation_plan_recovered" if same else "task_id_bound",
                "ticket": prior["ticket"], "physical": prior["physical"]}
    ticket = preparation_ticket(task, lease, epoch, saved["physical"], name, value, 1)
    db.execute("INSERT INTO logical_tasks VALUES (?,?,?,?,?,?,?,?,?,?,?,?,'pending')",
               (task, name, value, lease, epoch, borrower, authority,
                saved["contract"], saved["contract_generation"], saved["physical"], ticket, 1))
    store_ticket(db, ticket, task, lease, epoch, borrower, authority, saved["physical"], name, value, 1)
    return {"decision": "preparation_planned", "ticket": ticket, "physical": saved["physical"], "epoch": epoch}


def note_dispatch(db, ticket, task, lease, epoch, physical, name, value):
    """Mirror one logical dispatch intent into the independent physical attempts book."""
    text(ticket, "ticket")
    text(task, "task")
    text(lease, "lease")
    text(physical, "physical")
    text(name, "name")
    text(value, "value")
    integer(epoch, "epoch", 1)
    if not physical_state(db, physical):
        return {"decision": "physical_unknown"}
    prior = one(db, "SELECT * FROM dispatch_intents WHERE ticket=?", (ticket,))
    if prior:
        same = (prior["task"], prior["lease"], prior["epoch"], prior["physical"],
                prior["name"], prior["value"]) == (task, lease, epoch, physical, name, value)
        return {"decision": "dispatch_recovered" if same else "dispatch_ticket_bound", "ticket": ticket}
    pending = one(db, "SELECT ticket FROM dispatch_intents WHERE task=? AND phase='pending'", (task,))
    if pending:
        return {"decision": "task_dispatch_pending", "ticket": pending["ticket"]}
    db.execute("INSERT INTO dispatch_intents VALUES (?,?,?,?,?,?,?,'pending')",
               (ticket, task, lease, epoch, physical, name, value))
    return {"decision": "dispatch_noted", "ticket": ticket}


def record_attempt(db, physical, serial, ticket, task, name, value_digest, path, reply):
    """Transcribe one execution entry from the independent driver's own journal."""
    text(physical, "physical")
    text(ticket, "ticket")
    text(task, "task")
    text(name, "name")
    text(value_digest, "value_digest")
    text(path, "path")
    integer(serial, "serial", 1)
    choice(reply, ("received", "recovered"), "reply")
    if not physical_state(db, physical):
        return {"decision": "physical_unknown"}
    prior = one(db, "SELECT * FROM physical_attempts WHERE physical=? AND serial=?", (physical, serial))
    if prior:
        same = (prior["ticket"], prior["task"], prior["name"], prior["value_digest"], prior["path"]) == (
            ticket, task, name, value_digest, path)
        return {"decision": "attempt_recovered" if same else "attempt_serial_bound",
                "physical": physical, "serial": serial}
    latest = one(db, "SELECT MAX(serial) AS top FROM physical_attempts WHERE physical=?",
                 (physical,))["top"] or 0
    if serial != latest + 1:
        return {"decision": "attempt_serial_gap", "expected": latest + 1}
    if one(db, "SELECT 1 FROM physical_attempts WHERE ticket=?", (ticket,)):
        return {"decision": "ticket_already_executed"}
    db.execute("INSERT INTO physical_attempts VALUES (?,?,?,?,?,?,?,?)",
               (physical, serial, ticket, task, name, value_digest, path, reply))
    return {"decision": "attempt_recorded", "physical": physical, "serial": serial}


def confirmation_receipt(task, ticket, physical, serial, value_digest):
    """Canonical receipt shared by the physical confirmation and the logical completion."""
    return digest(["confirmation", task, ticket, physical, serial, value_digest])


def confirm_preparation(db, task, ticket, physical, serial):
    """Bind one recorded physical attempt to one logical task, exactly once."""
    text(task, "task")
    text(ticket, "ticket")
    text(physical, "physical")
    integer(serial, "serial", 1)
    intent = one(db, "SELECT * FROM dispatch_intents WHERE ticket=?", (ticket,))
    if not intent:
        return {"decision": "dispatch_unknown"}
    existing = one(db, "SELECT * FROM preparation_confirmations WHERE task=?", (task,))
    if existing:
        same = (existing["ticket"], existing["physical"], existing["serial"]) == (ticket, physical, serial)
        return {"decision": "confirmation_recovered" if same else "task_already_confirmed",
                "receipt": existing["receipt"], "value_digest": existing["value_digest"]}
    if intent["phase"] != "pending":
        return {"decision": "dispatch_not_pending", "phase": intent["phase"]}
    if (intent["task"], intent["physical"]) != (task, physical):
        return {"decision": "dispatch_task_mismatch"}
    attempt = one(db, "SELECT * FROM physical_attempts WHERE physical=? AND serial=?", (physical, serial))
    if not attempt:
        return {"decision": "attempt_unknown"}
    if (attempt["ticket"], attempt["task"]) != (ticket, task):
        return {"decision": "attempt_ticket_mismatch"}
    if one(db, "SELECT 1 FROM preparation_confirmations WHERE physical=? AND serial=?", (physical, serial)):
        return {"decision": "attempt_already_bound"}
    receipt = confirmation_receipt(task, ticket, physical, serial, attempt["value_digest"])
    db.execute("INSERT INTO preparation_confirmations VALUES (?,?,?,?,?,?)",
               (task, ticket, physical, serial, attempt["value_digest"], receipt))
    db.execute("UPDATE dispatch_intents SET phase='confirmed' WHERE ticket=?", (ticket,))
    return {"decision": "preparation_confirmed", "receipt": receipt, "value_digest": attempt["value_digest"]}


def complete_preparation(db, task, ticket, physical, serial, receipt, value_digest):
    """Complete the logical task from a confirmed physical receipt under the live lease."""
    text(task, "task")
    text(ticket, "ticket")
    text(physical, "physical")
    text(receipt, "receipt")
    text(value_digest, "value_digest")
    integer(serial, "serial", 1)
    row = one(db, "SELECT * FROM logical_tasks WHERE task=?", (task,))
    if not row:
        return {"decision": "task_unknown"}
    if row["phase"] == "completed":
        saved = one(db, "SELECT * FROM task_receipts WHERE task=?", (task,))
        same = saved and (saved["ticket"], saved["physical"], saved["serial"], saved["receipt"]) == (
            ticket, physical, serial, receipt)
        return {"decision": "completion_recovered" if same else "task_already_completed"}
    if row["ticket"] != ticket:
        return {"decision": "ticket_not_current"}
    held = ticket_state(db, ticket)
    if not held or held["phase"] != "outstanding":
        return {"decision": "ticket_not_outstanding"}
    saved = inspect_lease(db, row["lease"], row["epoch"], row["borrower"], row["authority"])
    if not saved:
        return {"decision": "lease_fenced"}
    if saved["physical"] != physical or row["physical"] != physical:
        return {"decision": "physical_mismatch"}
    if receipt != confirmation_receipt(task, ticket, physical, serial, value_digest):
        return {"decision": "receipt_mismatch"}
    db.execute("UPDATE logical_tasks SET phase='completed' WHERE task=?", (task,))
    db.execute("UPDATE preparation_tickets SET phase='consumed' WHERE ticket=?", (ticket,))
    db.execute("INSERT INTO task_receipts VALUES (?,?,?,?,?,?)",
               (task, ticket, physical, serial, value_digest, receipt))
    db.execute("INSERT INTO driver_residue VALUES (?,?,?,?,?) ON CONFLICT(physical,kind,name) DO UPDATE "
               "SET value=excluded.value,scope=excluded.scope",
               (physical, "prepared", row["name"], row["value"], saved["scope"]))
    return {"decision": "preparation_completed", "task": task, "physical": physical, "receipt": receipt}


def forfeit_preparation(db, task, ticket):
    """Formally end one ticket's right to deliver a usable result for the task."""
    text(task, "task")
    text(ticket, "ticket")
    row = one(db, "SELECT * FROM logical_tasks WHERE task=?", (task,))
    if not row:
        return {"decision": "task_unknown"}
    if row["phase"] != "pending":
        return {"decision": "task_not_pending"}
    if row["ticket"] != ticket:
        return {"decision": "ticket_not_current"}
    held = ticket_state(db, ticket)
    if held["phase"] == "forfeited":
        return {"decision": "forfeiture_recovered"}
    db.execute("UPDATE preparation_tickets SET phase='forfeited' WHERE ticket=?", (ticket,))
    return {"decision": "preparation_forfeited", "task": task, "ticket": ticket}


def note_forfeit(db, ticket):
    """Mirror a ticket forfeiture into the independent physical attempts book."""
    text(ticket, "ticket")
    intent = one(db, "SELECT * FROM dispatch_intents WHERE ticket=?", (ticket,))
    if not intent:
        return {"decision": "dispatch_unknown"}
    if intent["phase"] == "forfeited":
        return {"decision": "forfeit_recovered"}
    if intent["phase"] == "confirmed":
        return {"decision": "dispatch_already_confirmed"}
    db.execute("UPDATE dispatch_intents SET phase='forfeited' WHERE ticket=?", (ticket,))
    return {"decision": "dispatch_forfeited", "ticket": ticket}


def redirect_preparation(db, task, lease, epoch, borrower, authority):
    """Move a forfeited task to a different physical under another live lease."""
    text(task, "task")
    row = one(db, "SELECT * FROM logical_tasks WHERE task=?", (task,))
    if not row:
        return {"decision": "task_unknown"}
    if row["phase"] != "pending":
        return {"decision": "task_not_pending"}
    held = ticket_state(db, row["ticket"])
    if not held or held["phase"] != "forfeited":
        return {"decision": "ticket_still_outstanding"}
    saved = inspect_lease(db, lease, epoch, borrower, authority)
    if not saved:
        return {"decision": "lease_fenced"}
    if saved["physical"] == row["physical"]:
        return {"decision": "fallback_must_change_physical"}
    sequence = row["sequence"] + 1
    ticket = preparation_ticket(task, lease, epoch, saved["physical"], row["name"], row["value"], sequence)
    db.execute("UPDATE logical_tasks SET lease=?,epoch=?,borrower=?,authority=?,contract=?,"
               "contract_generation=?,physical=?,ticket=?,sequence=? WHERE task=?",
               (lease, epoch, borrower, authority, saved["contract"], saved["contract_generation"],
                saved["physical"], ticket, sequence, task))
    store_ticket(db, ticket, task, lease, epoch, borrower, authority,
                 saved["physical"], row["name"], row["value"], sequence)
    return {"decision": "preparation_redirected", "ticket": ticket, "physical": saved["physical"]}


def note_reply(db, physical, serial, ticket, task, name, value_digest, path):
    """File a late driver reply as history of the original physical attempt only."""
    text(physical, "physical")
    text(ticket, "ticket")
    text(task, "task")
    text(name, "name")
    text(value_digest, "value_digest")
    text(path, "path")
    integer(serial, "serial", 1)
    if not physical_state(db, physical):
        return {"decision": "physical_unknown"}
    intent = one(db, "SELECT * FROM dispatch_intents WHERE ticket=?", (ticket,))
    if intent and intent["phase"] == "pending" and not one(
            db, "SELECT 1 FROM preparation_confirmations WHERE task=?", (intent["task"],)):
        return {"decision": "reply_still_actionable"}
    prior = one(db, "SELECT * FROM physical_attempts WHERE physical=? AND serial=?", (physical, serial))
    if prior:
        same = (prior["ticket"], prior["task"], prior["name"], prior["value_digest"], prior["path"]) == (
            ticket, task, name, value_digest, path)
        if not same:
            return {"decision": "reply_attempt_mismatch"}
        db.execute("UPDATE physical_attempts SET reply='late' WHERE physical=? AND serial=?",
                   (physical, serial))
    else:
        latest = one(db, "SELECT MAX(serial) AS top FROM physical_attempts WHERE physical=?",
                     (physical,))["top"] or 0
        if serial != latest + 1:
            return {"decision": "attempt_serial_gap", "expected": latest + 1}
        if one(db, "SELECT 1 FROM physical_attempts WHERE ticket=?", (ticket,)):
            return {"decision": "ticket_already_executed"}
        db.execute("INSERT INTO physical_attempts VALUES (?,?,?,?,?,?,?,'late')",
                   (physical, serial, ticket, task, name, value_digest, path))
    return {"decision": "reply_recorded_as_history", "physical": physical, "serial": serial}


RESULT_NAME = "prepared.r"
JOURNAL_NAME = "driver-journal.jsonl"


def content_digest(data):
    """Digest the exact bytes the driver wrote to its fixed-path preparation file."""
    return hashlib.sha256(data).hexdigest()


def read_journal(directory):
    """Read the independent driver's own execution journal, oldest entry first."""
    path = Path(directory) / JOURNAL_NAME
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def driver_prepare(directory, ticket, task, name, value, physical):
    """Execute one preparation: write only the value to the fixed path, then journal it."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    journal = read_journal(directory)
    for entry in journal:
        if entry["ticket"] == ticket:
            return {"decision": "ticket_already_consumed", **entry}
    data = value.encode("utf-8")
    (directory / RESULT_NAME).write_bytes(data)
    entry = {"serial": len(journal) + 1, "ticket": ticket, "task": task, "name": name,
             "physical": physical, "value_digest": content_digest(data), "path": RESULT_NAME}
    with (directory / JOURNAL_NAME).open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n")
    return {"decision": "prepared", **entry}


def main(argv=None):
    parser = argparse.ArgumentParser(prog="connection_reuse.session",
                                     description="Independent simulated preparation driver")
    parser.add_argument("--dir", dest="directory", type=Path, required=True,
                        help="the driver's private directory holding its fixed-path file and journal")
    commands = parser.add_subparsers(dest="command", required=True)
    prepare = commands.add_parser("prepare", help="execute one ticketed preparation")
    for field in ("ticket", "task", "name", "value", "physical"):
        prepare.add_argument(f"--{field}", required=True)
    prepare.add_argument("--stop-before-reply", action="store_true",
                         help="finish the execution but exit before the control side receives the reply")
    commands.add_parser("stats", help="report the driver's own execution count")
    args = parser.parse_args(argv)
    if args.command == "stats":
        print(json.dumps({"executions": len(read_journal(args.directory))}, sort_keys=True))
        return 0
    reply = driver_prepare(args.directory, args.ticket, args.task, args.name, args.value, args.physical)
    if args.command == "prepare" and args.stop_before_reply and reply["decision"] == "prepared":
        os._exit(17)
    print(json.dumps(reply, ensure_ascii=False, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())


COMMANDS = {"operate": operate, "taint-ledger": ledger, "session-lookup": session_lookup,
            "plan-preparation": plan_preparation, "note-dispatch": note_dispatch,
            "record-attempt": record_attempt, "confirm-preparation": confirm_preparation,
            "complete-preparation": complete_preparation, "forfeit-preparation": forfeit_preparation,
            "note-forfeit": note_forfeit, "redirect-preparation": redirect_preparation,
            "note-reply": note_reply}
