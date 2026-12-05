"""AWS Lambda entrypoint.

Install the optional extra first: ``pip install 'jamfkit[aws]'``.
The handler is created on first invocation so importing this module in unit
tests does not require mangum.
"""

from __future__ import annotations

from typing import Any

_handler: Any = None


def handler(event: dict, context: object) -> dict:
    global _handler
    if _handler is None:
        from mangum import Mangum

        from jamfkit.webhook.app import app

        _handler = Mangum(app)
    return _handler(event, context)
