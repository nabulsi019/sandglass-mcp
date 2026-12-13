"""The observation marker's deprecation warning is silenced, narrowly (#184).

The marker stays notifications/roots/list_changed (the owner chose option 1
in #184), but the SDK's real send_roots_list_changed warns that roots are
deprecated (SEP-2577). _observe silences only that warning, only for that
call; any other warning from the same call still gets through.
"""

import asyncio
import warnings

import pytest
from mcp import ClientSession

from sandglass import client


class FakeReadStream:
    """Never read: with OBSERVE_SECONDS at 0 the idle wait doesn't run."""


class FakeSession:
    """Borrows the SDK's real, @deprecated send_roots_list_changed, so the
    warning is the SDK's own. That method sends through send_notification,
    which here only records what was sent."""

    send_roots_list_changed = ClientSession.send_roots_list_changed

    def __init__(self):
        self.sent = []

    async def send_notification(self, notification):
        self.sent.append(notification.method)


class NoisyFakeSession(FakeSession):
    """The same call, plus a warning of another category at call time."""

    def send_roots_list_changed(self):
        warnings.warn("some other warning", RuntimeWarning)
        return ClientSession.send_roots_list_changed(self)


def observe(session) -> dict:
    record = {}
    asyncio.run(client._observe(session, FakeReadStream(), record))
    return record


def test_marker_is_sent_without_the_deprecation_warning(monkeypatch):
    monkeypatch.setattr(client, "OBSERVE_SECONDS", 0)
    session = FakeSession()
    with warnings.catch_warnings():
        warnings.simplefilter("error")  # any warning that gets out fails the test
        record = observe(session)
    assert session.sent == ["notifications/roots/list_changed"]  # sent once, unchanged
    assert record["observation"] == {"seconds": 0, "ended_early": False}


def test_other_warnings_from_the_call_are_not_silenced(monkeypatch):
    monkeypatch.setattr(client, "OBSERVE_SECONDS", 0)
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        with pytest.raises(RuntimeWarning, match="some other warning"):
            observe(NoisyFakeSession())
