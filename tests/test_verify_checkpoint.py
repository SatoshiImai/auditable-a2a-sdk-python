"""Going on from where a verification of a partition stopped reports what one of the whole partition would (§11)."""

import copy
import dataclasses
from typing import Any

import pytest
from auditable_mcp import AmcpUsageError, SealedRecord

from auditable_a2a import AMCP_SPEC_VERSION, Countersign, Level, execution_report
from auditable_a2a.audit_host import A2aAuditHost
from auditable_a2a.session_store import InMemorySessionStore
from auditable_a2a.verify import A2aVerifyCheckpoint, A2aVerifyReport, SessionEvidence, verify_a2a_ledger
from tests.test_verify import _Clock, _evidence, _id, _Sender

_TASK = 'task-1'


def _event(session_id: str, n: int, outcome: str = 'attempted') -> dict[str, object]:
    """A wire event of the session, carrying an operation's context the checks do not read."""
    return {
        'id': _id(n),
        'spec_version': AMCP_SPEC_VERSION,
        'ts': '2026-10-15T00:00:00.000Z',
        'session_id': session_id,
        'action_type': 'db.read',
        'mutates': False,
        'egress': False,
        'target_resource': {'kind': 'table', 'ref': 'customers'},
        'action_context': {'large': 'x' * 64},
        'outcome': outcome,
    }
    # end def


def _report(session_id: str, n: int, attempt_id: str) -> dict[str, object]:
    """An execution report's attempt."""
    return execution_report(
        {
            'id': _id(n),
            'ts': '2026-10-15T00:00:00.000Z',
            'sessionId': session_id,
            'attemptId': attempt_id,
            'execution': 'not-performed',
        },
        'attempted',
    )
    # end def


async def _eventful() -> tuple[list[SealedRecord], list[SessionEvidence]]:
    """A partition of two sessions holding a finding of every kind §11's checks make across records.

    A report naming no accepted attempt, a second report on one attempt, records after a close, and attempts
    resolved after the end.
    """
    host = A2aAuditHost.create('client-a', Level.L1, Countersign.NONE, store=InMemorySessionStore(), clock=_Clock())
    first, first_auth = await host.open_session(delegate='https://agent.example', expires_at='2026-11-15T00:00:00Z')
    second, second_auth = await host.open_session(delegate='https://agent.example', expires_at='2026-11-15T00:00:00Z')
    to_first = _Sender(host, first_auth.scheme, first_auth.credentials)
    to_second = _Sender(host, second_auth.scheme, second_auth.credentials)
    await to_first({'taskId': _TASK, 'event': _event(first, 1)})
    await to_second({'taskId': _TASK, 'event': _event(second, 10)})
    await to_first({'taskId': _TASK, 'event': _report(first, 2, _id(99))})
    await to_first({'taskId': _TASK, 'event': _report(first, 3, _id(1))})
    await to_second({'taskId': _TASK, 'event': _event(second, 11)})
    await to_first({'taskId': _TASK, 'event': _report(first, 4, _id(1))})
    await to_first({'taskId': _TASK, 'close': True})
    await to_first({'taskId': _TASK, 'event': _event(first, 1, 'success')})
    await host.end_session(second)
    await to_second({'taskId': _TASK, 'event': _event(second, 10, 'success')})
    await to_second({'taskId': _TASK, 'event': _report(second, 12, _id(11))})
    return host.records(), [_evidence(host.session(first)), _evidence(host.session(second))]
    # end def


def _compared(report: A2aVerifyReport) -> Any:
    """The report with its checkpoints left out, for comparing what it reports."""
    return dataclasses.replace(report, checkpoint=None, amcp=dataclasses.replace(report.amcp, checkpoint=None))
    # end def


def _in_pieces(records: list[SealedRecord], sessions: list[SessionEvidence], cuts: list[int]) -> A2aVerifyReport:
    """Verify `records` in pieces cut at `cuts`, each piece going on from the one before."""
    checkpoint: A2aVerifyCheckpoint | None = None
    result: A2aVerifyReport | None = None
    start = 0
    for end in [*cuts, len(records)]:
        result = verify_a2a_ledger(records[start:end], sessions, resume_from=checkpoint)
        checkpoint = result.checkpoint
        start = end
        # end for
    assert result is not None
    return result
    # end def


async def test_the_partition_holds_findings_so_the_comparisons_compare_findings() -> None:
    records, sessions = await _eventful()
    whole = verify_a2a_ledger(records, sessions)
    assert len(whole.findings) > 1
    assert whole.records_after_close
    assert whole.resolved_after_end
    # end def


async def test_reports_what_the_whole_partition_reports_wherever_it_is_cut() -> None:
    records, sessions = await _eventful()
    whole = _compared(verify_a2a_ledger(records, sessions))
    for cut in range(len(records) + 1):
        assert _compared(_in_pieces(records, sessions, [cut])) == whole, f'cut at {cut}'
        # end for
    # end def


async def test_reports_what_the_whole_partition_reports_going_on_record_by_record() -> None:
    records, sessions = await _eventful()
    cuts = list(range(1, len(records)))
    assert _compared(_in_pieces(records, sessions, cuts)) == _compared(verify_a2a_ledger(records, sessions))
    # end def


async def test_reads_the_sessions_as_they_stand_when_it_goes_on() -> None:
    """An end recorded since the checkpoint is applied to every record, those read before it included."""
    records, sessions = await _eventful()
    before = [dataclasses.replace(session, end=None, anomalies=None) for session in sessions]
    first = verify_a2a_ledger(records[:5], before)
    resumed = verify_a2a_ledger(records[5:], sessions, resume_from=first.checkpoint)
    assert _compared(resumed) == _compared(verify_a2a_ledger(records, sessions))
    # end def


async def test_refuses_a_position_made_up_outside_a_verification() -> None:
    records, sessions = await _eventful()
    with pytest.raises(AmcpUsageError):
        verify_a2a_ledger(records[1:], sessions, resume_from=A2aVerifyCheckpoint(count=1, computed_digest='0' * 64))
        # end with
    # end def


async def test_refuses_to_go_on_under_another_countersignature_requirement() -> None:
    records, sessions = await _eventful()
    first = verify_a2a_ledger(records[:3], sessions)
    with pytest.raises(AmcpUsageError):
        verify_a2a_ledger(records[3:], sessions, resume_from=first.checkpoint, countersignature_required=True)
        # end with
    # end def


async def test_refuses_to_go_on_once_a_level_2_session_first_appears() -> None:
    records, sessions = await _eventful()
    first = verify_a2a_ledger(records[:3], sessions)
    with_level_2 = [*sessions, SessionEvidence(session_id='level-2-session', level=Level.L2)]
    with pytest.raises(AmcpUsageError):
        verify_a2a_ledger(records[3:], with_level_2, resume_from=first.checkpoint)
        # end with
    # end def


async def test_refuses_to_go_on_once_a_session_holding_records_before_the_checkpoint_is_passed_otherwise() -> None:
    records, sessions = await _eventful()
    first = verify_a2a_ledger(records[:4], sessions)
    one, *others = sessions
    snapshot = [
        dataclasses.replace(one, key_snapshot={'keys': []}, attestation_keys='https://agent.example/keys'),
        *others,
    ]
    with pytest.raises(AmcpUsageError):
        verify_a2a_ledger(records[4:], snapshot, resume_from=first.checkpoint)
        # end with
    with pytest.raises(AmcpUsageError):
        verify_a2a_ledger(records[4:], others, resume_from=first.checkpoint)
        # end with
    # end def


async def test_goes_on_when_a_session_is_first_seen_after_the_checkpoint() -> None:
    records, sessions = await _eventful()
    one = sessions[0]
    cut = next(index for index, record in enumerate(records) if record.event.get('session_id') == one.session_id) + 1
    first = verify_a2a_ledger(records[:cut], [one])
    resumed = verify_a2a_ledger(records[cut:], sessions, resume_from=first.checkpoint)
    assert _compared(resumed) == _compared(verify_a2a_ledger(records, sessions))
    # end def


async def test_reads_what_a_record_carried_when_it_was_read_whatever_the_caller_changes_afterwards() -> None:
    records, sessions = await _eventful()
    copies = copy.deepcopy(records)
    first = verify_a2a_ledger(copies[:6], sessions)
    for record in copies[:6]:
        context = record.event.get('action_context')
        if isinstance(context, dict):
            context['attemptId'] = 'changed'
            # end if
        # end for
    resumed = verify_a2a_ledger(copies[6:], sessions, resume_from=first.checkpoint)
    assert _compared(resumed) == _compared(verify_a2a_ledger(records, sessions))
    # end def


async def test_refuses_what_is_not_a_checkpoint_as_a_usage_error() -> None:
    records, sessions = await _eventful()
    with pytest.raises(AmcpUsageError):
        verify_a2a_ledger(records[1:], sessions, resume_from='checkpoint')  # type: ignore[arg-type]
        # end with
    # end def


async def test_reads_every_entry_passed_under_one_session_id_when_it_compares_the_sessions() -> None:
    records, sessions = await _eventful()
    one, *others = sessions
    unversioned = SessionEvidence(session_id=one.session_id, level=Level.L1)
    first = verify_a2a_ledger(records[:4], [dataclasses.replace(one, key_snapshot={'keys': []}), unversioned, *others])
    with pytest.raises(AmcpUsageError):
        verify_a2a_ledger(records[4:], [one, unversioned, *others], resume_from=first.checkpoint)
        # end with
    # end def


async def test_two_reports_of_the_same_findings_are_equal_whichever_verification_made_them() -> None:
    records, sessions = await _eventful()
    assert verify_a2a_ledger(records, sessions) == verify_a2a_ledger(records, sessions)
    # end def
