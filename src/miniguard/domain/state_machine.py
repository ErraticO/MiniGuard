"""SendRequest state machine and single-use ReleaseTicket registry."""

from __future__ import annotations

import threading
import uuid

from miniguard.domain.models import ReleaseTicket, RequestState, SendRequest

VALID_TRANSITIONS: dict[RequestState, frozenset[RequestState]] = {
    RequestState.INTERCEPTED: frozenset({
        RequestState.INSPECTING,
        RequestState.UNABLE_TO_INSPECT,
        RequestState.CANCELLED,
    }),
    RequestState.INSPECTING: frozenset({
        RequestState.RELEASED,
        RequestState.REVIEW_REQUIRED,
        RequestState.BLOCKED,
        RequestState.UNABLE_TO_INSPECT,
        RequestState.CANCELLED,
    }),
    RequestState.REVIEW_REQUIRED: frozenset({
        RequestState.INSPECTING,
        RequestState.RELEASED,
        RequestState.BLOCKED,
        RequestState.CANCELLED,
    }),
    RequestState.RELEASED: frozenset({
        RequestState.DELIVERING,
        RequestState.CANCELLED,
    }),
    RequestState.DELIVERING: frozenset({
        RequestState.DELIVERED,
        RequestState.HANDED_TO_PAGE,
        RequestState.DELIVERY_UNKNOWN,
        RequestState.CANCELLED,
    }),
    RequestState.BLOCKED: frozenset(),
    RequestState.UNABLE_TO_INSPECT: frozenset(),
    RequestState.DELIVERED: frozenset(),
    RequestState.HANDED_TO_PAGE: frozenset(),
    RequestState.DELIVERY_UNKNOWN: frozenset(),
    RequestState.CANCELLED: frozenset(),
}


class InvalidStateTransitionError(RuntimeError):
    """Raised when a SendRequest attempts an illegal lifecycle transition."""


def transition_request(
    request: SendRequest, target: RequestState, *, reason: str = ""
) -> None:
    """Transition SendRequest to target state if allowed by lifecycle invariants."""
    allowed = VALID_TRANSITIONS.get(request.state, frozenset())
    if target not in allowed:
        raise InvalidStateTransitionError(
            f"Cannot transition {request.request_id} from {request.state} to {target}"
        )
    request.state = target
    if reason:
        request.reason = reason


class ReleaseTicketStore:
    """Thread-safe single-use atomic store for issued ReleaseTickets."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._tickets: dict[str, ReleaseTicket] = {}
        self._latest_revision_by_request: dict[str, int] = {}

    def issue(
        self,
        request: SendRequest,
        patched_texts: dict[str, str],
    ) -> ReleaseTicket:
        """Issue a single-use ReleaseTicket bound to the current request snapshot."""
        if request.state != RequestState.RELEASED:
            raise InvalidStateTransitionError(
                f"Request {request.request_id} must be RELEASED before issuing ticket"
            )
        ticket = ReleaseTicket(
            ticket_id=f"tkt_{uuid.uuid4().hex[:16]}",
            request_id=request.request_id,
            revision=request.snapshot.revision,
            destination=request.snapshot.destination,
            policy_version=request.policy_version,
            payload_hash=ReleaseTicket.compute_hash(patched_texts),
        )
        with self._lock:
            self._tickets[ticket.ticket_id] = ticket
            self._latest_revision_by_request[request.request_id] = request.snapshot.revision
        return ticket

    def consume(
        self,
        ticket_id: str,
        *,
        destination: str,
        policy_version: str,
        patched_texts: dict[str, str],
    ) -> ReleaseTicket:
        """Atomically pop and verify a ReleaseTicket for outbound delivery."""
        with self._lock:
            ticket = self._tickets.pop(ticket_id, None)
            if ticket is None:
                raise InvalidStateTransitionError("ReleaseTicket missing or already consumed")
            latest_rev = self._latest_revision_by_request.get(ticket.request_id)

        if latest_rev != ticket.revision:
            raise InvalidStateTransitionError("Stale revision cannot be delivered")
        if ticket.destination != destination or ticket.policy_version != policy_version:
            raise InvalidStateTransitionError("Ticket destination or policy version mismatch")
        if ticket.payload_hash != ReleaseTicket.compute_hash(patched_texts):
            raise InvalidStateTransitionError("Payload hash mismatch against ReleaseTicket")
        return ticket
