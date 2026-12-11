from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any


@dataclass(frozen=True)
class AuditEvent:
    actor: str
    action: str
    resource: str
    outcome: str
    tenant_id: str | None = None
    at: datetime | None = None

    def timestamp(self) -> datetime:
        return self.at if self.at is not None else datetime.now(UTC)


class AuditSink:
    """Protocol-shaped base: record one audit event or raise nothing.

    Products plug their table writer in (`SqlAuditSink` ships with the
    SQLAlchemy stores); the null sink keeps call sites unconditional.
    """

    def record(self, event: AuditEvent) -> None:  # pragma: no cover - protocol
        raise NotImplementedError

    def record_in_session(self, session: Any, event: AuditEvent) -> None:
        """Write the event inside the caller's transaction.

        Transactional admin mutations (role/activation, password reset,
        force-logout) call this so the mutation and its required audit row
        commit or roll back together. Sinks backed by their own
        connection must override it; the default fails closed instead of
        silently writing the event in a second transaction.
        """
        raise NotImplementedError(
            f"{type(self).__name__} does not support transactional audit writes"
        )


class NullAuditSink(AuditSink):
    """Audit explicitly disabled.

    `record_in_session` is intentionally a no-op so an app that installs
    no audit sink keeps working; production deployments must pass a real
    sink (`SqlAuditSink`) to get the required admin audit rows.
    """

    def record(self, event: AuditEvent) -> None:
        del event

    def record_in_session(self, session: Any, event: AuditEvent) -> None:
        del session, event
