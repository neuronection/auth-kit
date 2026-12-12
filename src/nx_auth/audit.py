from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

#: Maximum number of extra detail keys and value length kept on one audit
#: row. Details are display metadata (role/is_active), never credentials.
MAX_DETAIL_KEYS = 8
MAX_DETAIL_VALUE = 200


class AuditUnavailableError(RuntimeError):
    """A required audit write has no usable sink.

    Raised by `NullAuditSink.record_in_session` and by any sink that does
    not implement the transactional path, so a required admin audit can
    never be silently dropped.
    """


def bounded_details(details: dict[str, str] | None) -> dict[str, str] | None:
    """Trim optional audit details to a small, secret-free payload."""
    if not details:
        return None
    return {
        str(key)[:64]: str(value)[:MAX_DETAIL_VALUE]
        for key, value in list(details.items())[:MAX_DETAIL_KEYS]
    }


@dataclass(frozen=True)
class AuditEvent:
    actor: str
    action: str
    resource: str
    outcome: str
    tenant_id: str | None = None
    at: datetime | None = None
    #: Optional non-secret display metadata (e.g. `is_admin`/`is_active`).
    details: dict[str, str] | None = None

    def timestamp(self) -> datetime:
        return self.at if self.at is not None else datetime.now(UTC)


class AuditSink:
    """Protocol-shaped base: record one audit event or raise nothing.

    Products plug their table writer in (`SqlAuditSink` ships with the
    SQLAlchemy stores); the null sink keeps best-effort call sites
    unconditional, but required admin writes fail closed.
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
        raise AuditUnavailableError(
            f"{type(self).__name__} does not support transactional audit writes"
        )


class NullAuditSink(AuditSink):
    """Audit explicitly disabled for best-effort events only.

    Required admin mutations fail closed: `record_in_session` raises
    `AuditUnavailableError`, so an app that installs no sink cannot
    silently claim a role change was audited. Production admin surfaces
    must install a real sink (`SqlAuditSink`) or their own
    `TransactionalAuditSink`.
    """

    def record(self, event: AuditEvent) -> None:
        del event

    def record_in_session(self, session: Any, event: AuditEvent) -> None:
        del session, event
        raise AuditUnavailableError(
            "admin mutations require a transactional audit sink; "
            "NullAuditSink is best-effort only"
        )
