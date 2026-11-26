"""Complete clean, quarantine, and affinity recovery paths."""
from contextlib import closing
import sqlite3

from .case import Pool


class VerticalCases(Pool):
    def test_lost_operation_and_reset_reply_recover_to_clean_reissue(self):
        self.seed()
        self.dirty(lost=True)
        ledger = self.decide("taint_history_available", "taint-ledger", physical=self.physical)["entries"]
        self.assertEqual([(row["kind"], row["effect"]) for row in ledger],
                         [("transaction", "set"), ("context", "set"), ("prepared", "unknown")])
        self.release()
        self.approve()
        self.plan("affinity", expected="affinity_taint_uncertain")
        plan = self.plan()
        seal = plan["seal"]
        self.step(seal, "probe", "reset_step_out_of_order")
        first = self.step(seal, "rollback")["receipt"]
        self.checkout(self.ordinary, "dana-first-attempt", "physical_unavailable")
        self.admit(seal, first, "reset_evidence_incomplete")
        progress = self.restart("reset-progress", "reset_progress_recovered", job="reset-1", agent=self.agent, seal=seal)
        self.assertEqual(progress["proofs"], [{"step": "rollback", "receipt": first}])
        self.assertEqual(self.step(seal, "rollback", "reset_step_recovered")["receipt"], first)
        for step in plan["steps"][1:]:
            final = self.step(seal, step)["receipt"]
        self.admit(seal, "old-probe", "reset_receipt_mismatch")
        self.admit(seal, final)
        self.assertEqual(self.checkout(self.ordinary, "dana-lease")["physical"], self.physical)
        self.assertEqual(self.state()["driver_residue"], [])
        self.assert_replay()

    def test_contract_rotation_mid_reset_supersedes_affinity_then_cleans(self):
        self.seed()
        self.dirty()
        self.release()
        self.plan("affinity", expected="affinity_approval_required")
        self.approve()
        plan = self.plan("affinity")
        for step in plan["steps"]:
            receipt = self.step(plan["seal"], step)["receipt"]
        self.decide("borrower_rotated", "rotate-borrower", **self.specialist, successor="new-robin",
                    scope="warehouse:reporting", profile="affinity")
        self.admit(plan["seal"], receipt, "affinity_contract_fenced")
        self.checkout(self.specialist, "obsolete", "borrower_fenced")
        clean = self.restart("escalate-clean", "clean_reset_superseded_affinity", job="reset-1", agent=self.agent,
                             seal=plan["seal"], clean_job="need-clean")
        self.step(plan["seal"], "probe", "reset_job_fenced")
        self.finish(clean, job="need-clean")
        self.assertEqual(self.checkout(self.ordinary, "general-lease")["retained_statements"], [])
        self.assertEqual({row["phase"] for row in self.state()["reset_jobs"]}, {"superseded", "admitted"})
        self.assert_replay()

    def test_orphaned_borrower_quarantines_and_replacement_retains_forensics(self):
        self.seed()
        self.dirty(lost=True)
        self.decide("orphan_lease_mismatch", "contain-orphan", physical=self.physical, lease="incorrect", epoch=1,
                    agent=self.agent, reason="borrower lost")
        self.checkout(self.ordinary, "attempt", "physical_unavailable")
        self.restart("contain-orphan", "physical_quarantined", physical=self.physical, lease=self.lease["lease"],
                     epoch=1, agent=self.agent, reason="borrower lost")
        self.operate("rollback", "transaction", expected="lease_fenced")
        self.decide("lease_fenced", "release", **self.lease)
        self.decide("replacement_registered", "replace", physical=self.physical, replacement="socket-10", agent=self.agent)
        other = self.restart("replace", "replacement_recovered", physical=self.physical, replacement="socket-10", agent=self.agent)
        self.assertEqual(other["physical"], "socket-10")
        self.decide("replacement_already_bound", "replace", physical=self.physical, replacement="socket-11", agent=self.agent)
        self.checkout(self.ordinary, "old-socket", "physical_unavailable")
        self.checkout(self.ordinary, "next-socket", physical="socket-10")
        self.assertEqual({item["physical"] for item in self.state()["driver_residue"]}, {self.physical})
        self.assertEqual(len(self.state()["driver_residue"]), 3)
        self.assert_replay()

    def test_exact_affinity_and_clean_routes_give_different_valid_physical_reissue(self):
        self.seed()
        self.dirty()
        self.release()
        self.approve()
        twin = self.workdir / "independent-clean.sqlite"
        with closing(sqlite3.connect(self.database)) as source, closing(sqlite3.connect(twin)) as copy:
            source.backup(copy)
        plan = self.plan("affinity")
        self.finish(plan, "affinity_readmitted")
        self.checkout(self.ordinary, "outsider", "affinity_authority_mismatch")
        issued = self.checkout(self.specialist, "same-authority", "affinity_reissued")
        self.assertEqual(issued["retained_statements"], ["load-routes"])
        exact = {**self.lease, "lease": "same-authority", "epoch": issued["epoch"]}
        handle = self.decide("prepared_handle_usable", "session-lookup", kind="prepared", name="load-routes", **exact)
        self.assertEqual(handle["value"], "warehouse scope")
        self.decide("session_residue_absent", "session-lookup", kind="context", name="temporary-zone", **exact)
        self.assert_replay()
        self.database = twin
        self.finish(self.plan())
        self.assertEqual(self.checkout(self.ordinary, "unrestricted")["retained_statements"], [])
        self.assertEqual(self.state()["driver_residue"], [])
        self.assertTrue(self.cli("audit")["verified"])
