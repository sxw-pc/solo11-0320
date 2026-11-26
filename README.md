# 连接池状态验净复用台

A local simulator for physical connection reuse in a warehouse reporting service. A borrower may leave an open transaction, temporary context, or prepared handles. The workbench records both modeled driver state and what the borrower actually observed. A connection can return as generally clean, be reserved for exact-authority affinity, or remain isolated until a fresh replacement is issued.

## Run offline

Use Python 3.11+ from the repository root. Runtime dependencies are Python's standard library and SQLite.

```powershell
python -B -m connection_reuse --db reuse.sqlite demo
python -B -m connection_reuse --db reuse.sqlite audit
python -B -m connection_reuse --db reuse.sqlite snapshot
python -B -m unittest discover -s tests -t . -v
```

`demo --fixture exclusive-checkout` runs inventory and borrower operations independently. `demo --fixture partial-proof-quarantine` exercises a stopped reset and rejected reissue. Use a fresh database for each recording. The default demo shows clean reuse after a lost reply, authorized prepared-handle affinity, and an orphan requiring replacement.

## Operate each subsystem

```powershell
python -B -m connection_reuse --db ops.sqlite register p1 '{"physical":"connection-A","reset_agent":"driver-admin"}'
python -B -m connection_reuse --db ops.sqlite grant-borrower b1 '{"contract":"reporting","borrower":"ariel","authority":"analytics","scope":"warehouse-reporting","profile":"affinity"}'
python -B -m connection_reuse --db ops.sqlite checkout c1 '{"physical":"connection-A","lease":"loan-1","contract":"reporting","borrower":"ariel","authority":"analytics","generation":1}'
python -B -m connection_reuse --db ops.sqlite operate o1 '{"lease":"loan-1","epoch":1,"borrower":"ariel","authority":"analytics","operation":"driver-call-1","action":"begin","name":"transaction"}'
python -B -m connection_reuse --db ops.sqlite release l1 '{"lease":"loan-1","epoch":1,"borrower":"ariel","authority":"analytics"}'
python -B -m connection_reuse --db ops.sqlite plan-reset t1 '{"physical":"connection-A","epoch":1,"agent":"driver-admin","job":"reset-1","profile":"clean"}'
```

| Subsystem | State and decisions |
| --- | --- |
| Pool and contracts | `register`, `grant-borrower`, `rotate-borrower`, `checkout`, `release`, `approve-affinity`, `inventory`. Checkout binds exact physical ID, lease epoch and contract generation. Release closes the authority to perform operations. A distinct borrower-side approval authorizes retaining prepared handles for its exact term. |
| Session taint | `operate`, `session-lookup`, `taint-ledger`. Records start and rollback, temporary context set and clear, and prepare and deallocate. `lost-after-apply` updates actual driver state while leaving uncertainty in the ledger. Operation retries preserve original confidence. |
| Reset custody | `plan-reset`, `reset-step`, `reset-progress`, `admit`, `escalate-clean`, `contain-orphan`, `quarantine`, `replace`. An ordered reset records before and after evidence for each step. The final probe checks actual residue. The reset agent can supersede an interrupted affinity job with a full clean reset. An orphan requires the exact unreturned lease to be contained. Replacement creates one fresh identity and leaves old evidence intact. |

General clean admission clears transaction, context and prepared handles. Exact-affinity admission can retain scoped prepared handles after clearing transaction and context. It needs the original contract's current authority, a per-release approval, and a ledger with no unresolved operations since the last proof. Affinity returns to that same contract generation. A replaced or quarantined physical connection cannot be checked out.

Every operation takes a request ID followed by a JSON object. `play` takes UTF-8 JSON Lines with `id`, `op`, and `inputs`. Exact request retries return the original result, and a fresh request reevaluates the current state. After interruption, call `reset-progress` with the original job and seal, then reissue the next step or retrieve an already durable receipt. `admit` needs the last step receipt and verifies the entire chain against the original observation and current modeled residue.

The model uses synthetic authority IDs and an offline driver stored in SQLite. It represents both an interrupted external reply and an actual SQLite transaction abort. The pool is scoped to safe session reuse, with individual physical identities as inputs.

Audit uses a read-only database transaction, rebuilds from original commands, and compares every decision and actual business row. Commands use exit 0 for business results, 2 for malformed input or execution errors, and audit uses exit 1 for divergence.
