"""Verification of a Client's ledger under this extension (§11), after a-MCP's own (a-MCP §11.4).

A session of a version this verifier does not implement, or whose version is not recorded, is reported unchecked
(§4.1, §11 Inputs); its records are still verified as a-MCP records.
"""

import copy
import json
import weakref
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Final, Literal

from auditable_mcp import (
    AmcpUsageError,
    CheckpointRefused,
    ExpectedIdentity,
    KeyRegistryVerifier,
    KeyRole,
    SealedRecord,
    VerifyCheckpoint,
    VerifyReport,
    export_checkpoint,
    import_checkpoint,
    verify_ledger,
)
from auditable_mcp.verify import CountersignatureChecker

from auditable_a2a.execution_report import EXECUTION_REPORT_ACTION_TYPE, is_execution_report
from auditable_a2a.keys import registry_from_jwks
from auditable_a2a.models import EXTENSION_URI, Countersign, Level
from auditable_a2a.session_store import SessionAnomaly, SessionEnd, SessionState
from auditable_a2a.version import VERSION


class A2aFinding(StrEnum):
    """This extension's findings (§11)."""

    ATTEMPT_AFTER_END = 'timberlandchapel.com/a2a-attempt-after-end'
    REPORT_UNMATCHED = 'timberlandchapel.com/a2a-report-unmatched'
    REPORT_DUPLICATED = 'timberlandchapel.com/a2a-report-duplicated'
    # end class


TIER1_FALLBACK: Final[dict[A2aFinding, str]] = {
    A2aFinding.ATTEMPT_AFTER_END: 'replay-detected',
    A2aFinding.REPORT_UNMATCHED: 'orphaned-outcome',
    A2aFinding.REPORT_DUPLICATED: 'replay-detected',
}
"""The a-MCP Tier-1 code each finding is read as by a consumer that knows only a-MCP (a-MCP §7.6)."""


@dataclass(frozen=True)
class Finding:
    """One finding of §11's checks."""

    code: str
    """An `A2aFinding`, or a-MCP's `signature-invalid` for check 1."""
    tier1: str
    session_id: str
    seq: int
    id: str
    detail: str
    # end class


@dataclass(frozen=True)
class SessionEvidence:
    """What the verifier needs of a session from outside the chain (§11 Inputs)."""

    session_id: str
    level: Level
    version: str | None = None
    """The version the session was opened for (§4.1); a session without it is not checked."""
    countersign: Countersign | None = None
    attestation_keys: str | None = None
    key_snapshot: Mapping[str, Any] | None = None
    bound_key_id: str | None = None
    end: SessionEnd | None = None
    anomalies: Sequence[SessionAnomaly] | None = None
    """The session's anomaly set; None when it was not recorded."""
    # end class


@dataclass(frozen=True)
class RecordAfterClose:
    """A record sealed in a session after the Server Agent closed it, to be read against the reason for the close."""

    session_id: str
    seq: int
    id: str
    # end class


Session = SessionEvidence | SessionState
"""A session as the verifier reads it: the evidence alone, or the whole state an audit host of this SDK keeps."""


@dataclass(frozen=True, eq=False)
class A2aVerifyCheckpoint:
    """Where a verification of a partition stopped, to go on from once the partition has grown (`resume_from`).

    It stands for a-MCP's checkpoint and what §11's checks read of each record, so that a later verification of
    the records sealed since reports what one of the whole partition would. Made only by `verify_a2a_ledger`: it
    always stands on a partition this verifier recomputed from genesis. §11's checks run again over every record
    read, against the sessions as they stand then, since a session that has since ended changes what they find;
    only a-MCP's recomputation goes on from where it stopped.

    Attributes:
        count: How many records the verification has read: the `seq` the next record must carry.
        computed_digest: The recomputed `record_hash` of the last record read.
    """

    count: int
    computed_digest: str
    # end class


@dataclass(frozen=True)
class _ReadRecord:
    """What §11's checks read of a record: the fields they compare, and nothing of what an operation carried."""

    seq: int
    event: Mapping[str, object]
    # end class


@dataclass(frozen=True)
class _CheckpointState:
    """What an `A2aVerifyCheckpoint` stands for, out of the caller's reach."""

    amcp: VerifyCheckpoint
    read: tuple[_ReadRecord, ...]
    countersignature_required: bool
    # For each session a record before the checkpoint belongs to, what its signatures were checked against.
    checked_against: Mapping[str, str]
    # Whether any Level-2 session was passed, which decides whether a-MCP had a signature checker.
    level_2: bool
    # end class


def _checked_against_of(sessions: Sequence[Session], session_id: str) -> str:
    """What a session's records were checked against (§5.1), or that it was not passed at all.

    Its level, the version it was opened for, and its key snapshot, for every entry passed under the id: which of
    them a checker is built from is the verifier's to choose. a-MCP does not check again what came before a
    checkpoint, so a session whose answer would differ now cannot be gone on with.
    """
    entries = [session for session in sessions if session.session_id == session_id]
    if not entries:
        return 'absent'
        # end if
    return json.dumps(
        [[str(entry.level), entry.version, entry.attestation_keys, entry.key_snapshot] for entry in entries],
        sort_keys=True,
        default=str,
    )
    # end def


# A checkpoint is a handle; its state is held here, so a caller cannot make one up.
_CHECKPOINT_STATES: 'weakref.WeakKeyDictionary[A2aVerifyCheckpoint, _CheckpointState]' = weakref.WeakKeyDictionary()

_READ_FIELDS: Final = ('id', 'session_id', 'key_id', 'outcome', 'action_type')
# An execution report is read whole by `is_execution_report`; it is small, and fixed by §8.6.
_REPORT_FIELDS: Final = ('mutates', 'egress', 'target_resource', 'action_context')


def _read_of(record: SealedRecord) -> _ReadRecord:
    """What §11's checks read of `record`: a copy, so a caller that changes its records afterwards changes nothing."""
    if not isinstance(record.event, Mapping):
        return _ReadRecord(seq=record.seq, event={})
        # end if
    fields = (
        (*_READ_FIELDS, *_REPORT_FIELDS)
        if record.event.get('action_type') == EXECUTION_REPORT_ACTION_TYPE
        else _READ_FIELDS
    )
    return _ReadRecord(
        seq=record.seq, event={name: copy.deepcopy(record.event[name]) for name in fields if name in record.event}
    )
    # end def


@dataclass(frozen=True)
class A2aVerifyReport:
    """a-MCP's verification of the partition and this extension's findings."""

    amcp: VerifyReport
    findings: list[Finding] = field(default_factory=list)
    resolved_after_end: list[str] = field(default_factory=list)
    """Attempts recorded `unresolved-attempt` and resolved after the end (§5.4, §11 check 4)."""
    records_after_close: list[RecordAfterClose] = field(default_factory=list)
    """Records sealed after an end caused by a close, listed apart from the findings (§11 check 2, §13.7)."""
    unchecked: list[str] = field(default_factory=list)
    """Checks that applied and could not run, for lack of an input (§11 Inputs)."""
    checkpoint: A2aVerifyCheckpoint | None = field(default=None, compare=False)
    """Where this verification stopped, to go on from with `resume_from` once the partition has grown.

    Not compared: two reports of the same findings are equal whichever verification made them."""

    @property
    def complete(self) -> bool:
        """True when neither a-MCP nor this extension found anything and nothing was left unchecked."""
        return self.amcp.complete and not self.findings and not self.unchecked
        # end def

    # end class


_Add = Callable[[A2aFinding, Session, _ReadRecord, str], None]


def _context(event: Mapping[str, object]) -> Mapping[str, object]:
    """The event's `action_context`, or an empty mapping."""
    context = event.get('action_context')
    return context if isinstance(context, dict) else {}
    # end def


def verify_a2a_ledger(
    records: list[SealedRecord],
    sessions: Sequence[Session],
    *,
    anchored_digest: str | None = None,
    countersignature_checker: CountersignatureChecker | None = None,
    countersignature_required: bool | None = None,
    expected_identity: ExpectedIdentity | None = None,
    resume_from: A2aVerifyCheckpoint | None = None,
) -> A2aVerifyReport:
    """Verify a partition of a Client's ledger and the sessions sealed in it (§11).

    Args:
        records: The partition's sealed records, in order.
        sessions: What the audit host keeps for each session (§5.1, §5.4): its `SessionState`, or the
            `SessionEvidence` drawn from another store.
        anchored_digest: The anchored tail digest, when there is one (a-MCP §8.3).
        countersignature_checker: The host-key check, when the chain is countersigned.
        countersignature_required: Whether every record must carry a countersignature; by default, whether
            any session was opened with `countersign: "host"`.
        expected_identity: The identity the partition is expected to hold, passed to a-MCP's verification
            (a-MCP §10.10).
        resume_from: Go on from where an earlier verification of the same partition stopped: the `checkpoint` its
            report returned, with only the records sealed since in `records`. The report is the one a verification
            of the whole partition would return. Pass the same checker and out-of-band inputs as before.

    Returns:
        The report.

    Raises:
        AmcpUsageError: `resume_from` was not returned by a verification, or whether records must be countersigned,
            or a session holding records before it, is passed otherwise than then (verify the whole partition then).
    """
    unchecked: list[str] = []
    known: list[Session] = []
    for session in sessions:
        if session.version is None:
            unchecked.append(f'version of session {session.session_id}: not recorded')
        elif session.version != EXTENSION_URI:
            unchecked.append(f'session {session.session_id}: version {session.version} is not implemented')
        else:
            known.append(session)
            # end if
        # end for

    # §5.1: each Level-2 record verifies against the snapshot of its own session.
    checkers: dict[str, KeyRegistryVerifier] = {}
    for session in known:
        if session.level != Level.L2:
            continue
            # end if
        if session.attestation_keys is None or session.key_snapshot is None:
            unchecked.append(f'signatures of session {session.session_id}: no key snapshot')
            continue
            # end if
        try:
            registry = registry_from_jwks(session.attestation_keys, session.key_snapshot, KeyRole.TOOL)
        except ValueError:
            unchecked.append(
                f'signatures of session {session.session_id}: the key snapshot is not a conforming key set'
            )
            continue
            # end try
        checkers[session.session_id] = KeyRegistryVerifier(registry)
        # end for

    def signature_checker(event: Mapping[str, object]) -> bool:
        # A session this verifier cannot check is reported unchecked above; its signatures are not judged invalid.
        verifier = checkers.get(str(event.get('session_id')))
        return verifier is None or verifier.check(event)
        # end def

    any_level_2 = any(session.level == Level.L2 for session in sessions)
    if countersignature_required is None:
        countersignature_required = any(session.countersign == Countersign.HOST for session in sessions)
        # end if
    resumed = _resumed_state(resume_from, countersignature_required, sessions, any_level_2)
    amcp = verify_ledger(
        records,
        anchored_digest,
        countersignature_checker=countersignature_checker,
        signature_checker=signature_checker if any_level_2 else None,
        expected_identity=expected_identity,
        countersignature_required=countersignature_required,
        resume_from=None if resumed is None else resumed.amcp,
    )
    # §11's checks read every record of the partition, those read before the checkpoint included.
    read = (*(() if resumed is None else resumed.read), *(_read_of(record) for record in records))

    findings: list[Finding] = []
    resolved_after_end: list[str] = []
    records_after_close: list[RecordAfterClose] = []

    def add(code: A2aFinding, session: Session, record: _ReadRecord, detail: str) -> None:
        findings.append(
            Finding(code, TIER1_FALLBACK[code], session.session_id, record.seq, str(record.event.get('id')), detail)
        )
        # end def

    for session in known:
        own = [record for record in read if record.event.get('session_id') == session.session_id]
        _check_bound_key(session, own, findings, unchecked)
        records_after_close.extend(_check_after_end(session, own, add, unchecked))
        _check_reports(session, own, add)
        if session.anomalies is None:
            if session.end is not None:
                unchecked.append(f'anomaly set of session {session.session_id}: not recorded')
                # end if
            continue
            # end if
        for anomaly in session.anomalies:
            if anomaly.kind == 'unresolved-attempt' and _resolved(anomaly.id, own):
                resolved_after_end.append(anomaly.id)
                # end if
            # end for
        # end for

    recorded = {session.session_id for session in sessions}
    for record in read:
        session_id = record.event.get('session_id')
        if isinstance(session_id, str) and session_id not in recorded:
            unchecked.append(f'session {session_id}: no session record')
            # end if
        # end for
    amcp_checkpoint = amcp.checkpoint
    if amcp_checkpoint is None:
        raise RuntimeError('a-MCP returned no checkpoint; auditable-mcp-sdk 0.5.1 or later is required')
        # end if
    checkpoint = A2aVerifyCheckpoint(count=amcp_checkpoint.count, computed_digest=amcp_checkpoint.computed_digest)
    checked_against: dict[str, str] = {}
    for record in read:
        # Named as the signature checker names a record's session.
        session_id = str(record.event.get('session_id'))
        if session_id not in checked_against:
            checked_against[session_id] = _checked_against_of(sessions, session_id)
            # end if
        # end for
    _CHECKPOINT_STATES[checkpoint] = _CheckpointState(
        amcp=amcp_checkpoint,
        read=read,
        countersignature_required=countersignature_required,
        checked_against=checked_against,
        level_2=any_level_2,
    )
    return A2aVerifyReport(
        amcp=amcp,
        findings=findings,
        resolved_after_end=resolved_after_end,
        records_after_close=records_after_close,
        unchecked=list(dict.fromkeys(unchecked)),
        checkpoint=checkpoint,
    )
    # end def


def _resumed_state(
    checkpoint: A2aVerifyCheckpoint | None,
    countersignature_required: bool,
    sessions: Sequence[Session],
    level_2: bool,
) -> _CheckpointState | None:
    """The state a verification goes on from, or None for a verification from genesis.

    Raises:
        AmcpUsageError: The checkpoint was not returned by a verification, or was made under another countersignature
            requirement or with a session holding records before it passed otherwise; either decides what a-MCP found
            before it.
    """
    if checkpoint is None:
        return None
        # end if
    state = _CHECKPOINT_STATES.get(checkpoint) if isinstance(checkpoint, A2aVerifyCheckpoint) else None
    if state is None:
        raise AmcpUsageError('resume_from must be the checkpoint a verification returned, not a made-up position')
        # end if
    if state.countersignature_required != countersignature_required:
        raise AmcpUsageError(
            'resume_from was made under another countersignature requirement; verify the whole partition instead'
        )
        # end if
    if state.level_2 != level_2:
        raise AmcpUsageError(
            'resume_from was made with another answer to whether any Level-2 session is passed, so the signatures '
            'before it were checked otherwise; verify the whole partition instead'
        )
        # end if
    for session_id, then in state.checked_against.items():
        if _checked_against_of(sessions, session_id) != then:
            raise AmcpUsageError(
                f'session {session_id} is not passed as it was when resume_from was made (its level, version or key '
                'snapshot, or whether it is passed at all); verify the whole partition instead'
            )
            # end if
        # end for
    return state
    # end def


def _check_bound_key(session: Session, own: list[_ReadRecord], findings: list[Finding], unchecked: list[str]) -> None:
    """Check 1: under Level 2, every record of the session is under the bound key."""
    if session.level != Level.L2:
        return
        # end if
    if session.bound_key_id is None:
        if own:
            unchecked.append(f'bound key of session {session.session_id}: not recorded')
            # end if
        return
        # end if
    for record in own:
        if record.event.get('key_id') != session.bound_key_id:
            findings.append(
                Finding(
                    'signature-invalid',
                    'signature-invalid',
                    session.session_id,
                    record.seq,
                    str(record.event.get('id')),
                    f"under key {record.event.get('key_id')}, not the session's bound key (§5.1)",
                )
            )
            # end if
        # end for
    # end def


def _check_after_end(
    session: Session, own: list[_ReadRecord], add: _Add, unchecked: list[str]
) -> list[RecordAfterClose]:
    """Check 2: nothing sealed after the end that the end refuses; the records sealed after a close, apart."""
    if session.end is None:
        if own:
            unchecked.append(f'end of session {session.session_id}: not recorded')
            # end if
        return []
        # end if
    after_close: list[RecordAfterClose] = []
    last_seq = -1 if session.end.last_seq is None else session.end.last_seq
    for record in (candidate for candidate in own if candidate.seq > last_seq):
        is_report = record.event.get('action_type') == EXECUTION_REPORT_ACTION_TYPE
        if record.event.get('outcome') == 'attempted' and not is_report:
            add(
                A2aFinding.ATTEMPT_AFTER_END,
                session,
                record,
                f'attempt sealed after the session ended at seq {last_seq}',
            )
            # end if
        if session.end.cause == 'close':
            after_close.append(RecordAfterClose(session.session_id, record.seq, str(record.event.get('id'))))
            # end if
        # end for
    return after_close
    # end def


def _check_reports(session: Session, own: list[_ReadRecord], add: _Add) -> None:
    """Check 3: each execution report names an accepted attempt of the session, once."""
    reported: dict[str, int] = {}
    for record in own:
        event = record.event
        if event.get('action_type') != EXECUTION_REPORT_ACTION_TYPE or event.get('outcome') != 'attempted':
            continue
            # end if
        # A report the Server Agent aborted was not accepted, and a new one may follow it (§8.6).
        if any(c.event.get('id') == event.get('id') and c.event.get('outcome') == 'aborted' for c in own):
            continue
            # end if
        attempt_id = _context(event).get('attemptId')
        attempt = next(
            (
                candidate
                for candidate in own
                if candidate.event.get('id') == attempt_id
                and candidate.event.get('outcome') == 'attempted'
                # An execution report is never itself the subject of one (§8.6).
                and candidate.event.get('action_type') != EXECUTION_REPORT_ACTION_TYPE
                and candidate.seq < record.seq
            ),
            None,
        )
        resolved_by_outcome = any(
            candidate.event.get('id') == attempt_id and candidate.event.get('outcome') != 'attempted'
            for candidate in own
        )
        shaped = is_execution_report(event) and event.get('session_id') == session.session_id
        if attempt is None or resolved_by_outcome or not shaped:
            detail = f'reports on {attempt_id}, no accepted unresolved attempt of this session'
            add(A2aFinding.REPORT_UNMATCHED, session, record, detail)
            continue
            # end if
        count = reported.get(str(attempt_id), 0) + 1
        reported[str(attempt_id)] = count
        if count > 1:
            add(A2aFinding.REPORT_DUPLICATED, session, record, f'a second accepted report on {attempt_id}')
            # end if
        # end for
    # end def


def _resolved(attempt_id: str, own: list[_ReadRecord]) -> bool:
    """Check 4: whether an attempt got an outcome or an execution report."""
    return any(
        (record.event.get('id') == attempt_id and record.event.get('outcome') != 'attempted')
        or (
            record.event.get('action_type') == EXECUTION_REPORT_ACTION_TYPE
            and _context(record.event).get('attemptId') == attempt_id
        )
        for record in own
    )
    # end def


_CHECKPOINT_FORMAT: Final = 'auditable-a2a-checkpoint/1'
_CHECKPOINT_SDK: Final = f'auditable-a2a-sdk-python@{VERSION}'


def _json_value(value: object, where: str) -> object:
    """A value written as JSON as it is, or refused: one JSON would not give back alike.

    Raises:
        CheckpointRefused: The value is of a type, or a float, JSON cannot give back alike.
    """
    if value is None or isinstance(value, (str, bool, int)):
        return value
        # end if
    if isinstance(value, float):
        if value != value or value in (float('inf'), float('-inf')):
            raise CheckpointRefused(f'{where} is a float JSON cannot hold')
            # end if
        return value
        # end if
    if isinstance(value, list):
        return [_json_value(item, where) for item in value]
        # end if
    if isinstance(value, Mapping) and all(isinstance(key, str) for key in value):
        return {key: _json_value(item, where) for key, item in value.items()}
        # end if
    raise CheckpointRefused(f'{where} is a {type(value).__name__}, which a checkpoint cannot carry')
    # end def


def _context_of(context: object) -> str:
    if not isinstance(context, str) or not context:
        raise CheckpointRefused('a checkpoint is exported and imported under a context, a non-empty string')
        # end if
    return context
    # end def


def export_a2a_checkpoint(checkpoint: A2aVerifyCheckpoint, *, context: str) -> str:
    """Write a checkpoint `verify_a2a_ledger` returned as text.

    The text is kept outside this process and read back by `import_a2a_checkpoint` in a process running this same
    SDK version. It carries a-MCP's checkpoint, exported under the same context, and what §11's checks read of each
    record, so it grows with the partition.

    Args:
        checkpoint: A checkpoint a verification returned.
        context: What the checkpoint is of, as the caller names it (the partition): an import must name it alike.
            It tells one partition's checkpoint from another's; it is stored as written and defends nothing.

    Returns:
        The checkpoint as text.

    Raises:
        CheckpointRefused: `checkpoint` is not one a verification returned, `context` is empty, or a record read holds
            a value JSON cannot give back alike.
    """
    state = _CHECKPOINT_STATES.get(checkpoint) if isinstance(checkpoint, A2aVerifyCheckpoint) else None
    if state is None:
        raise CheckpointRefused('only a checkpoint a verification returned is exported')
        # end if
    name = _context_of(context)
    return json.dumps(
        {
            'format': _CHECKPOINT_FORMAT,
            'sdk': _CHECKPOINT_SDK,
            'context': name,
            'count': checkpoint.count,
            'computedDigest': _json_value(checkpoint.computed_digest, 'the computed digest'),
            'amcp': export_checkpoint(state.amcp, context=name),
            'state': {
                'read': [
                    {
                        'seq': _json_value(record.seq, 'a record read'),
                        'event': _json_value(record.event, 'a record read'),
                    }
                    for record in state.read
                ],
                'countersignature_required': state.countersignature_required,
                'checked_against': [[session, against] for session, against in state.checked_against.items()],
                'level_2': state.level_2,
            },
        },
        separators=(',', ':'),
        allow_nan=False,
    )
    # end def


def import_a2a_checkpoint(serialized: str, *, trust_storage: Literal[True], context: str) -> A2aVerifyCheckpoint:
    """Read a checkpoint `export_a2a_checkpoint` wrote back, as one to pass as `resume_from`.

    Going on from it reports what going on from the checkpoint that was exported would. The caller vouches for where
    it was kept; its a-MCP checkpoint is read back under the same trust and context.

    Args:
        serialized: Text `export_a2a_checkpoint` wrote.
        trust_storage: True: the caller trusts where the text was kept as it trusts this verifier's memory.
        context: As named when it was exported.

    Returns:
        A checkpoint to pass as `resume_from`.

    Raises:
        CheckpointRefused: `trust_storage` is not True, `context` differs or is empty, or the text was not written by
            `export_a2a_checkpoint` of this SDK version over a-MCP of the version this SDK runs on.
    """
    try:
        return _a2a_checkpoint_from(serialized, trust_storage, context)
    except CheckpointRefused:
        raise
    except (ValueError, TypeError, OverflowError, RecursionError) as error:
        # A text nested past what the interpreter can walk, or otherwise not of this SDK's form.
        raise CheckpointRefused(f'a checkpoint does not read back: {type(error).__name__}') from error
        # end try
    # end def


def _a2a_checkpoint_from(serialized: str, trust_storage: object, context: str) -> A2aVerifyCheckpoint:
    """What `import_a2a_checkpoint` answers, read from the text; any failure but a refusal is the caller's to wrap."""
    if trust_storage is not True:
        raise CheckpointRefused('a checkpoint is imported only when the caller trusts its storage (trust_storage=True)')
        # end if
    name = _context_of(context)
    if not isinstance(serialized, str):
        raise CheckpointRefused('a checkpoint is text')
        # end if
    try:
        written = json.loads(serialized, parse_constant=_refuse_constant)
    except ValueError as error:
        raise CheckpointRefused('a checkpoint is not JSON') from error
        # end try
    if not isinstance(written, dict):
        raise CheckpointRefused('a checkpoint is not an object')
        # end if
    if written.get('format') != _CHECKPOINT_FORMAT:
        raise CheckpointRefused(f'a checkpoint of format {written.get("format")!r} is not one this SDK reads')
        # end if
    if written.get('sdk') != _CHECKPOINT_SDK:
        raise CheckpointRefused(f'a checkpoint written by {written.get("sdk")!r} is read back only by that SDK')
        # end if
    if written.get('context') != name:
        raise CheckpointRefused('a checkpoint is imported under the context it was exported under')
        # end if
    if not isinstance(written.get('amcp'), str):
        raise CheckpointRefused('a checkpoint carries a-MCP checkpoint as text')
        # end if
    amcp = import_checkpoint(written['amcp'], trust_storage=True, context=name)
    count = written.get('count')
    if type(count) is not int or count != amcp.count or written.get('computedDigest') != amcp.computed_digest:
        raise CheckpointRefused('a checkpoint does not say the count and digest its a-MCP checkpoint holds')
        # end if
    state = written.get('state')
    if not isinstance(state, dict) or not isinstance(state.get('read'), list):
        raise CheckpointRefused('state is not of the form this SDK writes')
        # end if
    read: list[_ReadRecord] = []
    for item in state['read']:
        if not isinstance(item, dict) or not isinstance(item.get('event'), dict) or 'seq' not in item:
            raise CheckpointRefused('state.read is not of the form this SDK writes')
            # end if
        read.append(_ReadRecord(seq=item['seq'], event=item['event']))
        # end for
    if len(read) != amcp.count:
        raise CheckpointRefused('a checkpoint does not carry what was read of every record its a-MCP checkpoint counts')
        # end if
    pairs = state.get('checked_against')
    if not isinstance(pairs, list) or not all(
        isinstance(pair, list) and len(pair) == 2 and all(isinstance(part, str) for part in pair) for pair in pairs
    ):
        raise CheckpointRefused('state.checked_against is not a list of pairs of strings')
        # end if
    countersignature_required = state.get('countersignature_required')
    level_2 = state.get('level_2')
    if not isinstance(countersignature_required, bool) or not isinstance(level_2, bool):
        raise CheckpointRefused('state is not of the form this SDK writes')
        # end if
    checkpoint = A2aVerifyCheckpoint(count=amcp.count, computed_digest=amcp.computed_digest)
    _CHECKPOINT_STATES[checkpoint] = _CheckpointState(
        amcp=amcp,
        read=tuple(read),
        countersignature_required=countersignature_required,
        checked_against={session: against for session, against in pairs},
        level_2=level_2,
    )
    return checkpoint
    # end def


def _refuse_constant(name: str) -> object:
    """NaN and the infinities, which this SDK never writes.

    Raises:
        CheckpointRefused: Always.
    """
    raise CheckpointRefused(f'a checkpoint holds {name}, which this SDK never writes')
    # end def
