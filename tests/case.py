"""Independent pool fixtures for warehouse-reporting sessions."""
import json

from .support import Workbench


class Pool(Workbench):
    physical = "socket-9"
    agent = "trusted-driver"
    ordinary = {"contract": "dispatch", "borrower": "dana", "authority": "dispatch-owner", "generation": 1}
    specialist = {"contract": "reporting", "borrower": "robin", "authority": "report-owner", "generation": 1}
    lease = {"lease": "initial-lease", "epoch": 1, "borrower": "robin", "authority": "report-owner"}

    def seed(self, profile="affinity"):
        self.decide("physical_registered", "register", physical=self.physical, reset_agent=self.agent)
        for party, kind in ((self.specialist, profile), (self.ordinary, "clean")):
            self.decide("borrower_authorized", "grant-borrower", **{k:v for k,v in party.items() if k != "generation"},
                        scope=f"warehouse:{party['contract']}", profile=kind)
        self.checkout(self.specialist, self.lease["lease"])

    def checkout(self, party, lease, expected="clean_reissued", physical=None):
        return self.decide(expected, "checkout", physical=physical or self.physical, lease=lease, **party)

    def operate(self, action, name, *, operation=None, reply="observed", expected="operation_observed", value=""):
        return self.decide(expected, "operate", **self.lease, action=action, name=name,
                           operation=operation or f"driver-{self.sequence+1}", reply=reply, value=value)

    def dirty(self, lost=False):
        self.operate("begin", "transaction")
        self.operate("set-context", "temporary-zone", value="west")
        self.operate("prepare", "load-routes", value="warehouse scope",
                     reply="lost-after-apply" if lost else "observed",
                     expected="operation_reply_lost" if lost else "operation_observed")

    def release(self):
        self.decide("reset_custody_transferred", "release", **self.lease)

    def approve(self, expected="affinity_approved", **changes):
        return self.decide(expected, "approve-affinity", **{**self.lease, **changes})

    def plan(self, profile="clean", job="reset-1", expected="reset_planned"):
        return self.decide(expected, "plan-reset", physical=self.physical, epoch=1, agent=self.agent, job=job, profile=profile)

    def step(self, seal, step, expected="reset_step_receipted", job="reset-1"):
        return self.decide(expected, "reset-step", job=job, agent=self.agent, seal=seal, step=step)

    def admit(self, seal, receipt, expected="clean_readmitted", job="reset-1"):
        return self.decide(expected, "admit", job=job, agent=self.agent, seal=seal, receipt=receipt)

    def finish(self, plan, expected="clean_readmitted", job="reset-1"):
        for step in plan["steps"]:
            receipt = self.step(plan["seal"], step, job=job)["receipt"]
        return self.admit(plan["seal"], receipt, expected, job)

    def restart(self, op, expected, **inputs):
        self.sequence += 1
        result = self.cli(op, f"resumed-{self.sequence}", json.dumps(inputs))
        self.assertEqual(result["decision"], expected, result)
        return result
