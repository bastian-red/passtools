import hashlib

import pytest
import requests

from passtools.hibp import HibpClient, HibpError


class FakeResponse:
    def __init__(self, text="", status=200):
        self.text = text
        self.status_code = status

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f"status {self.status_code}")


class FakeSession:
    """Records the requested URL/headers and returns a canned response."""

    def __init__(self, response=None, exc=None):
        self._response = response
        self._exc = exc
        self.last_url = None
        self.last_headers = None

    def get(self, url, headers=None, timeout=None):
        self.last_url = url
        self.last_headers = headers
        if self._exc:
            raise self._exc
        return self._response


def _suffix(password: str) -> str:
    return hashlib.sha1(password.encode()).hexdigest().upper()[5:]


def _prefix(password: str) -> str:
    return hashlib.sha1(password.encode()).hexdigest().upper()[:5]


def test_only_prefix_is_sent():
    session = FakeSession(FakeResponse(""))
    client = HibpClient(session=session)
    client.check_password("password")
    assert session.last_url.endswith(_prefix("password"))
    # full hash / suffix must never appear in the URL
    assert _suffix("password") not in session.last_url


def test_add_padding_header_present():
    session = FakeSession(FakeResponse(""))
    HibpClient(session=session, add_padding=True).check_password("hunter2")
    assert session.last_headers.get("Add-Padding") == "true"


def test_hit_returns_count():
    body = f"{_suffix('password')}:391\nFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:5\n"
    client = HibpClient(session=FakeSession(FakeResponse(body)))
    assert client.check_password("password") == 391


def test_miss_returns_zero():
    body = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:9\n"
    client = HibpClient(session=FakeSession(FakeResponse(body)))
    assert client.check_password("password") == 0


def test_padding_rows_ignored():
    # Padding rows carry count 0; a miss must still return 0.
    body = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB:0\nCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC:0\n"
    client = HibpClient(session=FakeSession(FakeResponse(body)))
    assert client.check_password("password") == 0


def test_suffix_match_is_case_insensitive():
    body = f"{_suffix('password').lower()}:12\n"
    client = HibpClient(session=FakeSession(FakeResponse(body)))
    assert client.check_password("password") == 12


def test_network_error_raises_hibperror():
    session = FakeSession(exc=requests.ConnectionError("offline"))
    with pytest.raises(HibpError):
        HibpClient(session=session).check_password("password")


def test_http_error_raises_hibperror():
    session = FakeSession(FakeResponse("", status=500))
    with pytest.raises(HibpError):
        HibpClient(session=session).check_password("password")


def test_empty_password_rejected():
    with pytest.raises(ValueError):
        HibpClient(session=FakeSession(FakeResponse(""))).check_password("")
