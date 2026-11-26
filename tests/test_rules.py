"""Boundary checks for lease exclusivity, session evidence, and reset recovery."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import subprocess
import sys
import threading

from connection_reuse.store import connect, submit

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
