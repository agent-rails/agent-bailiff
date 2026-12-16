from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from agent_warrant.ledger import TaskLedger

from agent_bailiff.docket.tasks import TaskRow


def mark_ledger_revocations(rows: Sequence[TaskRow], path: Path, writer_uid: int, group: int) -> None:
    keys = {(row.tenant, row.task) for row in rows}
    roots = {root for row in rows for root in row.roots}
    tenants = {row.tenant for row in rows}
    with TaskLedger.open_read_only(path, writer_uid, group) as ledger:
        revoked_tasks = ledger._query(
            lambda connection: {
                (tenant, task)
                for tenant, task in connection.execute("SELECT tenant_id, task_id FROM revoked_tasks")
                if (tenant, task) in keys
            }
        )
        revoked_roots = ledger._query(
            lambda connection: {
                binding for (binding,) in connection.execute("SELECT binding FROM revoked_bindings") if binding in roots
            }
        )
        revoked_tenants = ledger._query(
            lambda connection: {
                tenant for (tenant,) in connection.execute("SELECT tenant_id FROM revoked_tenants") if tenant in tenants
            }
        )
    for row in rows:
        row.ledger_revoked = (
            (row.tenant, row.task) in revoked_tasks
            or not row.roots.isdisjoint(revoked_roots)
            or row.tenant in revoked_tenants
        )
