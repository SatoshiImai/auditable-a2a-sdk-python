"""How a JSON body goes on the wire between a Task's side and its audit endpoint."""

import json


def wire_json(value: object) -> bytes:
    """A JSON body as the bytes that go on the wire: UTF-8 as written.

    A non-ASCII character escaped as `\\uXXXX` takes six bytes where UTF-8 takes three. A lone surrogate has no UTF-8
    form and is written as its JSON escape where it stands, so a body holding one is still written; the rest of it
    stays UTF-8.

    Args:
        value: The JSON-compatible body.

    Returns:
        Its JSON as bytes.
    """
    return json.dumps(value, ensure_ascii=False).encode('utf-8', 'backslashreplace')
    # end def
