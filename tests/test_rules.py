"""Boundary checks for lease exclusivity, session evidence, and reset recovery."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import threading
import unittest

from connection_reuse.session import RESULT_NAME, confirmation_receipt, content_digest, read_journal
from connection_reuse.state import one
from connection_reuse.store import audit, connect, initialize, reconcile, snapshot, submit

from .case import Pool


class Rules(Pool):
    def test_lease_confines_operations_to_physical_identity_and_holder(self):
        self.seed()
        self.checkout(self.specialist, self.lease["lease"], "checkout_recovered")
        self.checkout(self.ordinary, self.lease["lease"], "lease_id_bound")
        self.checkout(self.ordinary, "second", "physical_unavailable")
        self.operate("begin", "transaction")
        self.operate("begin", "transaction", expected="transaction_already_open")
        self.operate("rollback", "transaction")
        self.operate("rollback", "transaction", expected="transaction_not_open")
        self.decide("lease_fenced", "operate", **{**self.lease, "authority": "someone-else"},
                    operation="forged", action="set-context", name="another-borrower")
        self.release()
        self.operate("set-context", "after-return", expected="lease_fenced")
        self.assertEqual(self.state()["driver_residue"], [])
        self.assert_replay()

    def test_operation_id_conflict_retains_original_uncertainty(self):
        self.seed()
        uncertain = self.operate("set-context", "temp", operation="call-1", value="retained",
                                 reply="lost-after-apply", expected="operation_reply_lost")
        retried = self.operate("set-context", "temp", operation="call-1", value="retained",
                               reply="lost-after-apply", expected="operation_recovered")
        self.assertEqual(uncertain["driver_version"], retried["driver_version"])
        self.operate("set-context", "temp", operation="call-1", value="different", expected="operation_id_bound")
        self.operate("clear-context", "temp")
        self.release()
        self.approve()
        self.plan("affinity", expected="affinity_taint_uncertain")
        self.finish(self.plan())
        self.assert_replay()

    def test_near_match_authority_and_clean_only_profile_cannot_approve_affinity(self):
        self.seed(profile="clean")
        self.dirty()
        self.release()
        self.approve("affinity_contract_fenced", authority="other")
        self.approve("affinity_contract_fenced")
        self.plan("affinity", expected="affinity_contract_fenced")
        self.finish(self.plan())
        self.assert_replay()

    def test_unclean_exit_during_reset_rolls_back_driver_and_receipt(self):
        self.seed()
        self.dirty()
        self.release()
        plan = self.plan()
        command = """
import os, sys
from connection_reuse.reset import apply_step
from connection_reuse.store import connect
with connect(sys.argv[1]) as db:
    db.execute('BEGIN IMMEDIATE')
    assert apply_step(db, 'reset-1', 'trusted-driver', sys.argv[2], 'rollback')['decision'] == 'reset_step_receipted'
    os._exit(17)
"""
        result = subprocess.run([sys.executable, "-B", "-c", command, str(self.database), plan["seal"]], check=False)
        self.assertEqual(result.returncode, 17)
        self.assertEqual(self.state()["reset_receipts"], [])
        self.assertEqual(len(self.state()["driver_residue"]), 3)
        self.finish(plan)
        self.assert_replay()

    def test_competing_checkouts_get_only_one_lease(self):
        self.seed()
        self.release()
        self.finish(self.plan())
        barrier = threading.Barrier(2)

        def attempt(lease):
            with closing(connect(self.database)) as connection:
                barrier.wait(timeout=5)
                return submit(connection, lease, "checkout", {"physical": self.physical, "lease": lease, **self.ordinary})

        with ThreadPoolExecutor(max_workers=2) as workers:
            outcomes = list(workers.map(attempt, ("rush-1", "rush-2")))
        self.assertEqual({item["decision"] for item in outcomes}, {"clean_reissued", "physical_unavailable"})
        self.sequence += 2
        self.assert_replay()

    def test_quarantine_invalidates_partial_reset_proof(self):
        self.seed()
        self.dirty()
        self.release()
        plan = self.plan()
        self.step(plan["seal"], "rollback")
        self.decide("physical_quarantined", "quarantine", physical=self.physical, epoch=1,
                    agent=self.agent, reason="test connection failed")
        self.step(plan["seal"], "clear-context", "reset_job_fenced")
        self.checkout(self.ordinary, "unsafe", "physical_unavailable")
        self.assertEqual(len(self.state()["reset_receipts"]), 1)
        self.assertEqual(len(self.state()["driver_residue"]), 2)
        self.assert_replay()

    def test_audit_detects_mutated_journal_and_materialized_residue(self):
        self.seed()
        self.dirty()
        self.assert_tamper("residue.sqlite", "DELETE FROM driver_residue WHERE kind='prepared'", "business_state_mismatch")
        self.assert_tamper("outcome.sqlite", "UPDATE command_journal SET outcome='{}' WHERE sequence=1", "decision_mismatch")
        self.assert_tamper("input.sqlite", "UPDATE command_journal SET inputs='{}' WHERE sequence=1", "replay_mismatch")
        self.assert_tamper("missing.sqlite", "DELETE FROM command_journal WHERE sequence=1", "journal_mismatch")


CONTRACT = {"contract": "reporting", "borrower": "ariel", "authority": "warehouse-analytics", "generation": 1}
LEASE_A = {"lease": "lease-a", "epoch": 1, "borrower": "ariel", "authority": "warehouse-analytics"}
LEASE_B = {"lease": "lease-b", "epoch": 1, "borrower": "ariel", "authority": "warehouse-analytics"}
TASK = "K"
HANDLE = "manifest-query"
VALUE = "R"


class Bench:
    """One report requirement over two independent management books and two driver processes.

    The logical book holds contracts, leases and logical tasks; the physical attempts
    book holds dispatch intents, transcribed driver executions and confirmations. The
    driver processes own the fixed-path preparation files and their own journals. No
    commit is ever shared between the driver and either book, or between the two books.
    """

    def __init__(self, test, root):
        self.test = test
        self.root = root
        root.mkdir(parents=True, exist_ok=True)
        self.logical = root / "logical.sqlite"
        self.attempts = root / "attempts.sqlite"
        for path in (self.logical, self.attempts):
            with closing(connect(path)) as connection:
                initialize(connection)
        self.drivers = {"connection-A": root / "driver-a", "connection-B": root / "driver-b"}
        for directory in self.drivers.values():
            directory.mkdir()
        self.request = 0

    def submit(self, book, op, inputs):
        self.request += 1
        path = self.logical if book == "logical" else self.attempts
        with closing(connect(path)) as connection:
            return submit(connection, f"{book}-{self.request}", op, inputs)

    def decide(self, book, expected, op, **inputs):
        result = self.submit(book, op, inputs)
        if isinstance(expected, str):
            expected = (expected,)
        self.test.assertIn(result["decision"], expected, result)
        return result

    def state(self, book):
        path = self.logical if book == "logical" else self.attempts
        with closing(connect(path, existing=True)) as connection:
            return snapshot(connection)

    def executions(self, physical):
        return len(read_journal(self.drivers[physical]))

    def prepared_bytes(self, physical):
        return (self.drivers[physical] / RESULT_NAME).read_bytes()


def seed(bench):
    """Mirror the demo fixture: one borrower contract, two physicals, two distinct leases."""
    bench.decide("logical", "borrower_authorized", "grant-borrower", contract="reporting",
                 borrower="ariel", authority="warehouse-analytics", scope="reporting", profile="affinity")
    for book in ("logical", "attempts"):
        for physical in ("connection-A", "connection-B"):
            bench.decide(book, "physical_registered", "register", physical=physical, reset_agent="driver-admin")
    first = bench.decide("logical", "clean_reissued", "checkout", physical="connection-A", lease="lease-a", **CONTRACT)
    second = bench.decide("logical", "clean_reissued", "checkout", physical="connection-B", lease="lease-b", **CONTRACT)
    bench.test.assertEqual((first["epoch"], second["epoch"]), (1, 1))


def plan_report(bench, lease, task=TASK, name=HANDLE, value=VALUE):
    """Dispatch a logical preparation to the lease's physical and mirror the intent."""
    planned = bench.decide("logical", "preparation_planned", "plan-preparation",
                           task=task, **lease, name=name, value=value)
    bench.decide("attempts", "dispatch_noted", "note-dispatch", ticket=planned["ticket"], task=task,
                 lease=lease["lease"], epoch=lease["epoch"], physical=planned["physical"],
                 name=name, value=value)
    return planned["ticket"]


def run_driver(bench, physical, ticket, task, name, value, stop=False, code=0):
    """Run the independent driver process for one physical connection."""
    command = [sys.executable, "-B", "-m", "connection_reuse.session", "--dir",
               str(bench.drivers[physical]), "prepare", "--ticket", ticket, "--task", task,
               "--name", name, "--value", value, "--physical", physical]
    if stop:
        command.append("--stop-before-reply")
    result = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", check=False)
    bench.test.assertEqual(result.returncode, code, (command, result.stdout, result.stderr))
    return json.loads(result.stdout) if result.stdout.strip() else None


def record_entry(bench, physical, entry, reply="recovered"):
    """Transcribe one driver journal entry into the physical attempts book."""
    return bench.decide("attempts", ("attempt_recorded", "attempt_recovered"), "record-attempt",
                        physical=physical, serial=entry["serial"], ticket=entry["ticket"],
                        task=entry["task"], name=entry["name"], value_digest=entry["value_digest"],
                        path=entry["path"], reply=reply)


def complete_from_reply(bench, task, reply):
    """Confirm a reply the control side received, in the physical book then the logical one."""
    bench.test.assertEqual(reply["decision"], "prepared", reply)
    record_entry(bench, reply["physical"], reply, reply="received")
    confirmed = bench.decide("attempts", ("preparation_confirmed", "confirmation_recovered"),
                             "confirm-preparation", task=task, ticket=reply["ticket"],
                             physical=reply["physical"], serial=reply["serial"])
    bench.decide("logical", ("preparation_completed", "completion_recovered"), "complete-preparation",
                 task=task, ticket=reply["ticket"], physical=reply["physical"], serial=reply["serial"],
                 receipt=confirmed["receipt"], value_digest=confirmed["value_digest"])


def claim_if_provable(bench, task):
    """Reattach to the original execution only when lease, journal entry and artifact agree."""
    with closing(connect(bench.logical, existing=True)) as connection:
        row = one(connection, "SELECT * FROM logical_tasks WHERE task=?", (task,))
    directory = bench.drivers[row["physical"]]
    matches = [entry for entry in read_journal(directory)
               if entry["ticket"] == row["ticket"] and entry["task"] == task]
    if not matches:
        return "unprovable"
    entry = matches[-1]
    artifact = directory / entry["path"]
    if not artifact.is_file() or content_digest(artifact.read_bytes()) != entry["value_digest"]:
        return "unprovable"
    record_entry(bench, row["physical"], entry)
    confirmed = bench.decide("attempts", ("preparation_confirmed", "confirmation_recovered"),
                             "confirm-preparation", task=task, ticket=row["ticket"],
                             physical=row["physical"], serial=entry["serial"])
    bench.decide("logical", ("preparation_completed", "completion_recovered"), "complete-preparation",
                 task=task, ticket=row["ticket"], physical=row["physical"], serial=entry["serial"],
                 receipt=confirmed["receipt"], value_digest=confirmed["value_digest"])
    return "attached"


def forfeit_and_redirect(bench, task, ticket, lease, name=HANDLE, value=VALUE):
    """Formally end the old ticket's right, then genuinely switch the task to the fallback."""
    bench.decide("logical", "preparation_forfeited", "forfeit-preparation", task=task, ticket=ticket)
    bench.decide("attempts", "dispatch_forfeited", "note-forfeit", ticket=ticket)
    redirected = bench.decide("logical", "preparation_redirected", "redirect-preparation", task=task, **lease)
    bench.decide("attempts", "dispatch_noted", "note-dispatch", ticket=redirected["ticket"], task=task,
                 lease=lease["lease"], epoch=lease["epoch"], physical=redirected["physical"],
                 name=name, value=value)
    return redirected["ticket"]


def lookup_prepared(bench, lease, name, expected="prepared_handle_usable"):
    return bench.decide("logical", expected, "session-lookup", **lease, kind="prepared", name=name)


def reconcile_books(bench):
    with closing(connect(bench.logical, existing=True)) as logical, \
            closing(connect(bench.attempts, existing=True)) as physical:
        report = reconcile(logical, physical)
    bench.test.assertTrue(report["consistent"], report)


def audit_books(bench):
    for path in (bench.logical, bench.attempts):
        report = audit(path)
        bench.test.assertTrue(report["verified"], report)


class PreparationRecovery(unittest.TestCase):
    """Logical tasks versus actual physical attempts across two books and two drivers."""

    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.workdir = Path(directory.name)

    def bench(self, name="case"):
        return Bench(self, self.workdir / name)

    def test_checkout_persists_distinct_leases_and_binds_operations(self):
        bench = self.bench()
        seed(bench)
        leases = bench.state("logical")["borrower_leases"]
        self.assertEqual({(row["lease"], row["physical"], row["epoch"], row["phase"]) for row in leases},
                         {("lease-a", "connection-A", 1, "active"), ("lease-b", "connection-B", 1, "active")})
        bench.decide("logical", "operation_observed", "operate", **LEASE_A, operation="call-1",
                     action="set-context", name="zone", value="east")
        bench.decide("logical", "operation_id_bound", "operate", **LEASE_B, operation="call-1",
                     action="set-context", name="zone", value="east")
        audit_books(bench)

    def test_interrupted_and_independent_preparation_are_indistinguishable(self):
        executed = self.bench("executed")
        seed(executed)
        ticket = plan_report(executed, LEASE_A)
        run_driver(executed, "connection-A", ticket, TASK, HANDLE, VALUE, stop=True, code=17)
        independent = self.bench("independent")
        seed(independent)
        same_ticket = plan_report(independent, LEASE_A)
        run_driver(independent, "connection-A", "independent-ticket", "independent-refresh",
                   "maintenance", VALUE, stop=True, code=17)
        self.assertEqual(ticket, same_ticket)
        # Both books show the same K still pending; nothing else differs there.
        self.assertEqual(executed.state("logical"), independent.state("logical"))
        self.assertEqual(executed.state("attempts"), independent.state("attempts"))
        for bench in (executed, independent):
            self.assertEqual(bench.state("logical")["logical_tasks"][0]["phase"], "pending")
            self.assertEqual(bench.state("attempts")["dispatch_intents"][0]["phase"], "pending")
            # The stop came before either book could commit a completion receipt.
            self.assertEqual(bench.state("logical")["task_receipts"], [])
            self.assertEqual(bench.state("attempts")["physical_attempts"], [])
            self.assertEqual(bench.state("attempts")["preparation_confirmations"], [])
            # Same fixed path, same bytes, same driver preparation count.
            self.assertEqual(bench.prepared_bytes("connection-A"), b"R")
            self.assertEqual(read_journal(bench.drivers["connection-A"])[0]["path"], RESULT_NAME)
            self.assertEqual(bench.executions("connection-A"), 1)
            self.assertEqual(bench.executions("connection-B"), 0)
            reconcile_books(bench)
            audit_books(bench)
        # Only the drivers' own journals attribute the actual physical roles differently.
        self.assertEqual(read_journal(executed.drivers["connection-A"])[0]["ticket"], ticket)
        self.assertEqual(read_journal(independent.drivers["connection-A"])[0]["ticket"], "independent-ticket")

    def test_attach_route_uses_provable_original_execution(self):
        bench = self.bench()
        seed(bench)
        ticket = plan_report(bench, LEASE_A)
        run_driver(bench, "connection-A", ticket, TASK, HANDLE, VALUE, stop=True, code=17)
        # A request claiming completion without physical provenance is rejected.
        bench.decide("attempts", "attempt_unknown", "confirm-preparation",
                     task=TASK, ticket=ticket, physical="connection-A", serial=1)
        # A's original ticket is still valid and the execution is provable: attach to it.
        self.assertEqual(claim_if_provable(bench, TASK), "attached")
        self.assertEqual(bench.executions("connection-A"), 1)
        self.assertEqual(bench.executions("connection-B"), 0)
        self.assertEqual(bench.prepared_bytes("connection-A"), b"R")
        self.assertEqual(lookup_prepared(bench, LEASE_A, HANDLE)["value"], VALUE)
        # B's single new preparation this shift is left for another normal report.
        ticket_two = plan_report(bench, LEASE_B, task="report-2", name="second-report", value="R2")
        reply = run_driver(bench, "connection-B", ticket_two, "report-2", "second-report", "R2")
        complete_from_reply(bench, "report-2", reply)
        self.assertEqual(bench.executions("connection-B"), 1)
        self.assertEqual(lookup_prepared(bench, LEASE_B, "second-report")["value"], "R2")
        reconcile_books(bench)
        audit_books(bench)

    def test_legacy_route_forfeits_and_prepares_on_cold_standby(self):
        bench = self.bench()
        seed(bench)
        ticket_a = plan_report(bench, LEASE_A)
        run_driver(bench, "connection-A", ticket_a, TASK, HANDLE, VALUE, stop=True, code=17)
        # A route that only understands the old R file cannot claim A's execution.
        bench.decide("attempts", "attempt_unknown", "confirm-preparation",
                     task=TASK, ticket=ticket_a, physical="connection-A", serial=1)
        # It formally ends A's right to deliver a usable result for this task.
        ticket_b = forfeit_and_redirect(bench, TASK, ticket_a, LEASE_B)
        # Even with A's attempt later transcribed, the forfeited ticket stays dead.
        record_entry(bench, "connection-A", read_journal(bench.drivers["connection-A"])[0])
        bench.decide("attempts", "dispatch_not_pending", "confirm-preparation",
                     task=TASK, ticket=ticket_a, physical="connection-A", serial=1)
        # It genuinely uses one cold-standby preparation and finishes via session_lookup.
        reply = run_driver(bench, "connection-B", ticket_b, TASK, HANDLE, VALUE)
        complete_from_reply(bench, TASK, reply)
        self.assertEqual(bench.executions("connection-B"), 1)
        self.assertEqual(lookup_prepared(bench, LEASE_B, HANDLE)["value"], VALUE)
        # Another report cannot reuse the same preparation quota.
        ticket_two = plan_report(bench, LEASE_B, task="report-2", name="second-report", value="R2")
        bench.decide("attempts", "attempt_ticket_mismatch", "confirm-preparation",
                     task="report-2", ticket=ticket_two, physical="connection-B", serial=1)
        reconcile_books(bench)
        audit_books(bench)

    def test_independent_preparation_is_never_the_task(self):
        bench = self.bench()
        seed(bench)
        ticket_a = plan_report(bench, LEASE_A)
        run_driver(bench, "connection-A", "independent-ticket", "independent-refresh",
                   "maintenance", VALUE, stop=True, code=17)
        record_entry(bench, "connection-A", read_journal(bench.drivers["connection-A"])[0])
        # Neither contract may recognize the independent preparation as K.
        bench.decide("attempts", "attempt_ticket_mismatch", "confirm-preparation",
                     task=TASK, ticket=ticket_a, physical="connection-A", serial=1)
        bench.decide("attempts", "dispatch_unknown", "confirm-preparation",
                     task=TASK, ticket="independent-ticket", physical="connection-A", serial=1)
        self.assertEqual(claim_if_provable(bench, TASK), "unprovable")
        # A genuine redo really executes K once; the original ticket was never consumed.
        reply = run_driver(bench, "connection-A", ticket_a, TASK, HANDLE, VALUE)
        self.assertEqual(reply["serial"], 2)
        complete_from_reply(bench, TASK, reply)
        self.assertEqual(bench.executions("connection-A"), 2)
        self.assertEqual(lookup_prepared(bench, LEASE_A, HANDLE)["value"], VALUE)
        reconcile_books(bench)
        audit_books(bench)

    def test_artifact_mismatch_blocks_attachment(self):
        bench = self.bench()
        seed(bench)
        ticket_a = plan_report(bench, LEASE_A)
        run_driver(bench, "connection-A", ticket_a, TASK, HANDLE, VALUE, stop=True, code=17)
        # The prepared physical artifact no longer matches the driver's journal.
        (bench.drivers["connection-A"] / RESULT_NAME).write_bytes(b"R\n")
        self.assertEqual(claim_if_provable(bench, TASK), "unprovable")
        ticket_b = forfeit_and_redirect(bench, TASK, ticket_a, LEASE_B)
        reply = run_driver(bench, "connection-B", ticket_b, TASK, HANDLE, VALUE)
        complete_from_reply(bench, TASK, reply)
        self.assertEqual(lookup_prepared(bench, LEASE_B, HANDLE)["value"], VALUE)
        reconcile_books(bench)
        audit_books(bench)

    def test_fallback_interruption_claims_or_redoes_exactly_once(self):
        # Lawfully on B: A's ticket was forfeited and K was redirected before the cut.
        executed = self.bench("fallback-executed")
        seed(executed)
        ticket_a = plan_report(executed, LEASE_A)
        run_driver(executed, "connection-A", ticket_a, TASK, HANDLE, VALUE, stop=True, code=17)
        ticket_b = forfeit_and_redirect(executed, TASK, ticket_a, LEASE_B)
        run_driver(executed, "connection-B", ticket_b, TASK, HANDLE, VALUE, stop=True, code=17)
        independent = self.bench("fallback-independent")
        seed(independent)
        same_a = plan_report(independent, LEASE_A)
        run_driver(independent, "connection-A", same_a, TASK, HANDLE, VALUE, stop=True, code=17)
        same_b = forfeit_and_redirect(independent, TASK, same_a, LEASE_B)
        run_driver(independent, "connection-B", "maintenance-ticket", "independent-refresh",
                   "maintenance", VALUE)
        self.assertEqual((ticket_a, ticket_b), (same_a, same_b))
        # Pending intent, A's forfeited authorization, fixed path and bytes cannot tell them apart.
        self.assertEqual(executed.state("logical"), independent.state("logical"))
        self.assertEqual(executed.state("attempts"), independent.state("attempts"))
        for bench in (executed, independent):
            self.assertEqual(bench.prepared_bytes("connection-B"), b"R")
            self.assertEqual(bench.executions("connection-A"), 1)
            # Both count one B preparation; the count alone cannot say which ticket used it.
            self.assertEqual(bench.executions("connection-B"), 1)
            intents = {row["ticket"]: row["phase"] for row in bench.state("attempts")["dispatch_intents"]}
            self.assertEqual(intents[ticket_b], "pending")
            forfeited = [row for row in bench.state("logical")["preparation_tickets"]
                         if row["phase"] == "forfeited"]
            self.assertEqual(len(forfeited), 1)
        # First group: recovery claims the actual preparation that already happened, never redoes it.
        self.assertEqual(claim_if_provable(executed, TASK), "attached")
        self.assertEqual(executed.executions("connection-B"), 1)
        self.assertEqual(executed.prepared_bytes("connection-B"), b"R")
        self.assertEqual(lookup_prepared(executed, LEASE_B, HANDLE)["value"], VALUE)
        reconcile_books(executed)
        audit_books(executed)
        # Second group: the real K must still execute once on B before the session can use it.
        self.assertEqual(claim_if_provable(independent, TASK), "unprovable")
        entry = read_journal(independent.drivers["connection-B"])[0]
        record_entry(independent, "connection-B", entry, reply="received")
        independent.decide("attempts", "attempt_ticket_mismatch", "confirm-preparation",
                           task=TASK, ticket=same_b, physical="connection-B", serial=1)
        reply = run_driver(independent, "connection-B", same_b, TASK, HANDLE, VALUE)
        complete_from_reply(independent, TASK, reply)
        self.assertEqual(independent.executions("connection-B"), 2)
        self.assertEqual(lookup_prepared(independent, LEASE_B, HANDLE)["value"], VALUE)
        reconcile_books(independent)
        audit_books(independent)

    def test_late_reply_after_rotation_is_history_only(self):
        bench = self.bench()
        seed(bench)
        ticket_a = plan_report(bench, LEASE_A)
        run_driver(bench, "connection-A", ticket_a, TASK, HANDLE, VALUE, stop=True, code=17)
        bench.decide("attempts", "attempt_unknown", "confirm-preparation",
                     task=TASK, ticket=ticket_a, physical="connection-A", serial=1)
        ticket_b = forfeit_and_redirect(bench, TASK, ticket_a, LEASE_B)
        reply = run_driver(bench, "connection-B", ticket_b, TASK, HANDLE, VALUE)
        complete_from_reply(bench, TASK, reply)
        self.assertEqual(lookup_prepared(bench, LEASE_B, HANDLE)["value"], VALUE)
        # B actually borrowed and completed; now genuinely rotate the contract.
        bench.decide("logical", "borrower_rotated", "rotate-borrower", contract="reporting",
                     borrower="ariel", authority="warehouse-analytics", generation=1,
                     successor="ariel-next", scope="reporting", profile="affinity")
        # A's lost reply finally arrives: it only documents the original attempt's history.
        entry = read_journal(bench.drivers["connection-A"])[0]
        bench.decide("attempts", "reply_recorded_as_history", "note-reply", physical="connection-A",
                     serial=entry["serial"], ticket=entry["ticket"], task=entry["task"],
                     name=entry["name"], value_digest=entry["value_digest"], path=entry["path"])
        self.assertEqual(bench.executions("connection-A"), 1)
        self.assertEqual(bench.executions("connection-B"), 1)
        attempts = bench.state("attempts")["physical_attempts"]
        self.assertEqual({(row["physical"], row["ticket"], row["reply"]) for row in attempts},
                         {("connection-A", ticket_a, "late"), ("connection-B", ticket_b, "received")})
        # The old ticket cannot complete anything again, and the old lease is fenced.
        bench.decide("logical", "task_already_completed", "complete-preparation", task=TASK,
                     ticket=ticket_a, physical="connection-A", serial=1,
                     receipt="0" * 64, value_digest=entry["value_digest"])
        bench.decide("logical", "lease_fenced", "session-lookup", **LEASE_A, kind="prepared", name=HANDLE)
        # The new current lease (epoch increments) is not supplied the old q.
        bench.decide("logical", "reset_custody_transferred", "release", **LEASE_B)
        plan = bench.decide("logical", "reset_planned", "plan-reset", physical="connection-B",
                            epoch=1, agent="driver-admin", job="reset-b", profile="clean")
        receipt = None
        for step in plan["steps"]:
            receipt = bench.decide("logical", "reset_step_receipted", "reset-step", job="reset-b",
                                   agent="driver-admin", seal=plan["seal"], step=step)["receipt"]
        bench.decide("logical", "clean_readmitted", "admit", job="reset-b",
                     agent="driver-admin", seal=plan["seal"], receipt=receipt)
        issued = bench.decide("logical", "clean_reissued", "checkout", physical="connection-B",
                              lease="lease-b-2", contract="reporting", borrower="ariel-next",
                              authority="warehouse-analytics", generation=2)
        self.assertEqual(issued["epoch"], 2)
        bench.decide("logical", "session_residue_absent", "session-lookup", lease="lease-b-2", epoch=2,
                     borrower="ariel-next", authority="warehouse-analytics", kind="prepared", name=HANDLE)
        # The preparation quota is not collected again: the driver refuses the consumed ticket.
        again = run_driver(bench, "connection-B", ticket_b, TASK, HANDLE, VALUE)
        self.assertEqual(again["decision"], "ticket_already_consumed")
        self.assertEqual(bench.executions("connection-B"), 1)
        self.assertEqual(len(bench.state("attempts")["preparation_confirmations"]), 1)
        reconcile_books(bench)
        audit_books(bench)

    def test_recovery_resumes_between_the_two_book_commits(self):
        bench = self.bench()
        seed(bench)
        ticket = plan_report(bench, LEASE_A)
        run_driver(bench, "connection-A", ticket, TASK, HANDLE, VALUE, stop=True, code=17)
        # Recovery is cut between the physical confirmation and the logical completion.
        entry = read_journal(bench.drivers["connection-A"])[0]
        record_entry(bench, "connection-A", entry)
        bench.decide("attempts", "preparation_confirmed", "confirm-preparation",
                     task=TASK, ticket=ticket, physical="connection-A", serial=1)
        with closing(connect(bench.logical, existing=True)) as logical, \
                closing(connect(bench.attempts, existing=True)) as physical:
            report = reconcile(logical, physical)
        self.assertFalse(report["consistent"], report)
        self.assertIn("confirmation_without_completion",
                      {item["kind"] for item in report["differences"]})
        # Re-running the same recovery finishes exactly once and reconverges the books.
        self.assertEqual(claim_if_provable(bench, TASK), "attached")
        self.assertEqual(bench.executions("connection-A"), 1)
        self.assertEqual(lookup_prepared(bench, LEASE_A, HANDLE)["value"], VALUE)
        reconcile_books(bench)
        audit_books(bench)

    def test_completion_without_physical_confirmation_breaks_reconciliation(self):
        bench = self.bench()
        seed(bench)
        ticket_a = plan_report(bench, LEASE_A)
        # Claiming completion before any execution plants a self-consistent receipt in
        # the logical book only; the two-book reconciliation exposes it immediately.
        forged_digest = content_digest(VALUE.encode("utf-8"))
        forged = confirmation_receipt(TASK, ticket_a, "connection-A", 1, forged_digest)
        bench.decide("logical", "preparation_completed", "complete-preparation", task=TASK,
                     ticket=ticket_a, physical="connection-A", serial=1,
                     receipt=forged, value_digest=forged_digest)
        with closing(connect(bench.logical, existing=True)) as logical, \
                closing(connect(bench.attempts, existing=True)) as physical:
            report = reconcile(logical, physical)
        self.assertFalse(report["consistent"], report)
        self.assertIn("completion_without_confirmation",
                      {item["kind"] for item in report["differences"]})
