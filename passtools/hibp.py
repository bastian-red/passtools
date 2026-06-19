"""Have I Been Pwned "Pwned Passwords" client (k-anonymity model).

Only the first 5 characters of the password's SHA-1 hash ever leave the
machine. The API returns every hash suffix sharing that prefix together with a
breach count; we match the remaining suffix locally. The full password is never
transmitted.

API: https://haveibeenpwned.com/API/v3#PwnedPasswords (keyless, free).
"""

from __future__ import annotations

import hashlib

import requests

_RANGE_URL = "https://api.pwnedpasswords.com/range/{prefix}"
_DEFAULT_TIMEOUT = 8.0
_USER_AGENT = "passtools-password-checker (educational; https://github.com/)"


class HibpError(RuntimeError):
    """Raised when the breach lookup cannot be completed (network/HTTP error)."""


class HibpClient:
    """Thin client over the Pwned Passwords range endpoint."""

    def __init__(
        self,
        *,
        timeout: float = _DEFAULT_TIMEOUT,
        session: requests.Session | None = None,
        add_padding: bool = True,
    ) -> None:
        self.timeout = timeout
        self.add_padding = add_padding
        self._session = session or requests.Session()

    @staticmethod
    def _sha1_prefix_suffix(password: str) -> tuple[str, str]:
        digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
        return digest[:5], digest[5:]

    def check_password(self, password: str) -> int:
        """Return how many times ``password`` appears in known breaches.

        Returns 0 if the password is not found.

        Raises:
            HibpError: on any network or HTTP failure.
        """
        if not password:
            raise ValueError("password must not be empty")

        prefix, suffix = self._sha1_prefix_suffix(password)
        headers = {"User-Agent": _USER_AGENT}
        if self.add_padding:
            headers["Add-Padding"] = "true"

        try:
            response = self._session.get(
                _RANGE_URL.format(prefix=prefix),
                headers=headers,
                timeout=self.timeout,
            )
            response.raise_for_status()
        except requests.RequestException as exc:
            raise HibpError(f"HIBP request failed: {exc}") from exc

        return self._parse_count(response.text, suffix)

    @staticmethod
    def _parse_count(body: str, suffix: str) -> int:
        """Find ``suffix`` in a range response body and return its count.

        Padding rows (count 0) are naturally ignored: a real hit always has a
        positive count, and a miss returns 0.
        """
        for line in body.splitlines():
            line = line.strip()
            if not line or ":" not in line:
                continue
            line_suffix, _, count = line.partition(":")
            if line_suffix.upper() == suffix:
                try:
                    return int(count)
                except ValueError:
                    return 0
        return 0
