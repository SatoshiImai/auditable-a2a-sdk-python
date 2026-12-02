"""How a JSON body between a Task's side and its audit endpoint goes on the wire."""

import json

from auditable_a2a.wire import wire_json

WORDS = '告知書の開示'


def test_japanese_is_written_as_utf8_and_reads_back() -> None:
    """Non-ASCII goes out as UTF-8, not as six-byte escapes, and reads back to the same value."""
    body = wire_json({'disclose': WORDS})
    assert WORDS.encode() in body and b'\\u' not in body
    assert json.loads(body) == {'disclose': WORDS}
    # end def


def test_a_lone_surrogate_is_escaped_alone_and_the_body_is_still_written() -> None:
    """A lone surrogate has no UTF-8 form: it is written as its JSON escape, the Japanese beside it as UTF-8."""
    body = wire_json({'disclose': f'{WORDS}\ud800'})
    assert WORDS.encode() in body and b'\\ud800' in body
    assert json.loads(body.decode('utf-8')) == {'disclose': f'{WORDS}\ud800'}
    # end def
