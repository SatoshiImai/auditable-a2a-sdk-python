"""A checkpoint of a partition kept outside the process and read back goes on as the one it was exported from."""

import json
import tomllib
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from auditable_mcp import AmcpUsageError, CheckpointRefused, SealedRecord, export_checkpoint

from auditable_a2a.verify import (
    A2aVerifyCheckpoint,
    A2aVerifyReport,
    SessionEvidence,
    export_a2a_checkpoint,
    import_a2a_checkpoint,
    verify_a2a_ledger,
)
from auditable_a2a.version import VERSION
from tests.test_verify_checkpoint import _compared, _eventful

CONTEXT = 'tenant-a/partition-1'


def _kept(checkpoint: A2aVerifyCheckpoint) -> A2aVerifyCheckpoint:
    """Through text and back, as a process that kept it would read it."""
    return import_a2a_checkpoint(
        export_a2a_checkpoint(checkpoint, context=CONTEXT), trust_storage=True, context=CONTEXT
    )
    # end def


def _in_pieces(
    records: list[SealedRecord], sessions: list[SessionEvidence], cuts: list[int], keep: bool
) -> A2aVerifyReport:
    """Verify `records` in pieces cut at `cuts`, each going on from the one before, kept between pieces or not."""
    checkpoint: A2aVerifyCheckpoint | None = None
    report: A2aVerifyReport | None = None
    start = 0
    for end in [*cuts, len(records)]:
        resume_from = _kept(checkpoint) if checkpoint is not None and keep else checkpoint
        report = verify_a2a_ledger(records[start:end], sessions, resume_from=resume_from)
        checkpoint = report.checkpoint
        start = end
        # end for
    assert report is not None
    return report
    # end def


async def _exported(cut: int) -> tuple[str, list[SealedRecord], list[SessionEvidence]]:
    records, sessions = await _eventful()
    checkpoint = verify_a2a_ledger(records[:cut], sessions).checkpoint
    return export_a2a_checkpoint(checkpoint, context=CONTEXT), records, sessions
    # end def


async def test_reports_what_the_whole_partition_reports_wherever_it_is_cut() -> None:
    records, sessions = await _eventful()
    whole = _compared(verify_a2a_ledger(records, sessions))

    for cut in range(len(records) + 1):
        assert _compared(_in_pieces(records, sessions, [cut], keep=True)) == whole, f'cut at {cut}'
        # end for
    # end def


async def test_reports_what_going_on_in_the_process_reports_record_by_record() -> None:
    records, sessions = await _eventful()
    cuts = list(range(1, len(records)))
    kept = _compared(_in_pieces(records, sessions, cuts, keep=True))

    assert kept == _compared(_in_pieces(records, sessions, cuts, keep=False))
    assert kept == _compared(verify_a2a_ledger(records, sessions))
    # end def


async def test_writes_back_the_very_text_it_read_wherever_it_is_cut() -> None:
    records, _sessions = await _eventful()
    for cut in range(len(records) + 1):
        serialized, _records, _sessions = await _exported(cut)
        read = import_a2a_checkpoint(serialized, trust_storage=True, context=CONTEXT)
        assert export_a2a_checkpoint(read, context=CONTEXT) == serialized, f'cut at {cut}'
        # end for
    # end def


async def test_reads_the_sessions_as_they_stand_and_refuses_a_session_passed_otherwise() -> None:
    serialized, records, sessions = await _exported(5)
    resume_from = import_a2a_checkpoint(serialized, trust_storage=True, context=CONTEXT)

    assert _compared(verify_a2a_ledger(records[5:], sessions, resume_from=resume_from)) == _compared(
        verify_a2a_ledger(records, sessions)
    )
    with pytest.raises(AmcpUsageError):
        verify_a2a_ledger(records[5:], sessions[1:], resume_from=resume_from)
        # end with
    # end def


async def test_is_exported_only_when_a_verification_returned_it_under_a_context() -> None:
    records, sessions = await _eventful()
    checkpoint = verify_a2a_ledger(records, sessions).checkpoint

    with pytest.raises(CheckpointRefused):
        export_a2a_checkpoint(A2aVerifyCheckpoint(count=1, computed_digest='0' * 64), context=CONTEXT)
        # end with
    with pytest.raises(CheckpointRefused):
        export_a2a_checkpoint(checkpoint, context='')
        # end with
    with pytest.raises(CheckpointRefused):
        export_checkpoint(checkpoint, context=CONTEXT)  # type: ignore[arg-type]
        # end with
    # end def


async def test_is_imported_only_when_the_caller_trusts_its_storage_under_its_context() -> None:
    serialized, _records, _sessions = await _exported(5)

    with pytest.raises(CheckpointRefused):
        import_a2a_checkpoint(serialized, trust_storage=False, context=CONTEXT)  # type: ignore[arg-type]
        # end with
    with pytest.raises(CheckpointRefused):
        import_a2a_checkpoint(serialized, trust_storage=True, context='tenant-a/partition-2')
        # end with
    # end def


def _amcp_context(written: dict[str, Any]) -> None:
    amcp = json.loads(written['amcp'])
    amcp['context'] = 'tenant-a/partition-2'
    written['amcp'] = json.dumps(amcp)
    # end def


@pytest.mark.parametrize(
    'change',
    [
        pytest.param(lambda w: w.update(format='auditable-a2a-checkpoint/2'), id='another format'),
        pytest.param(lambda w: w.update(sdk='auditable-a2a-sdk-python@0.1.5'), id='another SDK version'),
        pytest.param(lambda w: w.update(sdk=f'auditable-a2a-sdk-ts@{VERSION}'), id='another language'),
        pytest.param(lambda w: w.update(count=1), id='a count its a-MCP checkpoint does not hold'),
        pytest.param(lambda w: w.update(count=float(w['count'])), id='a count that is not an int'),
        pytest.param(_amcp_context, id='an a-MCP checkpoint under another context'),
        pytest.param(lambda w: w.pop('amcp'), id='no a-MCP checkpoint'),
        pytest.param(lambda w: w['state'].pop('level_2'), id='a state missing a field'),
    ],
)
async def test_is_refused_when_the_text_is_not_what_it_wrote(change: Callable[[dict[str, Any]], None]) -> None:
    serialized, _records, _sessions = await _exported(5)
    written = json.loads(serialized)
    change(written)

    with pytest.raises(CheckpointRefused):
        import_a2a_checkpoint(json.dumps(written), trust_storage=True, context=CONTEXT)
        # end with
    # end def


async def test_is_refused_when_it_carries_less_of_what_was_read_than_its_a_mcp_checkpoint_counts() -> None:
    serialized, _records, _sessions = await _exported(5)
    written = json.loads(serialized)
    written['state']['read'].pop()

    with pytest.raises(CheckpointRefused):
        import_a2a_checkpoint(json.dumps(written), trust_storage=True, context=CONTEXT)
        # end with
    # end def


async def test_is_refused_as_checkpoint_refused_however_deep_it_nests_or_with_nan() -> None:
    serialized, _records, _sessions = await _exported(5)
    deep = serialized.replace('"format":', '"deep":' + '[' * 100_000 + '"x"' + ']' * 100_000 + ',"format":', 1)
    nan = serialized.replace('"level_2":false', '"level_2":NaN', 1).replace('"level_2":true', '"level_2":NaN', 1)

    for text in (deep, nan):
        assert text != serialized
        with pytest.raises(CheckpointRefused):
            import_a2a_checkpoint(text, trust_storage=True, context=CONTEXT)
            # end with
        # end for
    # end def


def test_the_version_a_checkpoint_is_written_under_is_the_package_version() -> None:
    pyproject = tomllib.loads((Path(__file__).resolve().parents[1] / 'pyproject.toml').read_text())

    assert pyproject['project']['version'] == VERSION
    # end def
