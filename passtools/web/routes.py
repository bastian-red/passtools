"""HTTP routes for the passtools web interface.

API contract (JSON in / JSON out):
    POST /api/analyze   {"password": str, "check_hibp": bool}  -> AnalysisResult
    POST /api/generate  {generation options}                   -> {"results": [...]}

Passwords are processed in-memory only and never logged or persisted.
"""

from __future__ import annotations

from flask import Blueprint, jsonify, render_template, request

from ..analyzer import analyze
from ..generator import GeneratorError, generate_passphrase, generate_password
from ..hibp import HibpClient, HibpError

bp = Blueprint("main", __name__)


@bp.get("/")
def index():
    return render_template("index.html")


@bp.post("/api/analyze")
def api_analyze():
    data = request.get_json(silent=True) or {}
    password = data.get("password", "")
    if not isinstance(password, str) or not password:
        return jsonify({"error": "password is required"}), 400

    result = analyze(password)

    if data.get("check_hibp"):
        try:
            result.pwned_count = HibpClient().check_password(password)
        except HibpError as exc:
            payload = result.to_dict()
            payload["hibp_error"] = str(exc)
            return jsonify(payload)

    return jsonify(result.to_dict())


@bp.post("/api/generate")
def api_generate():
    data = request.get_json(silent=True) or {}
    count = _clamp_int(data.get("count", 1), low=1, high=20)

    try:
        if data.get("passphrase"):
            results = [
                generate_passphrase(
                    words=_clamp_int(data.get("words", 5), low=1, high=20),
                    separator=str(data.get("separator", "-")),
                    capitalize=bool(data.get("capitalize", False)),
                    add_number=bool(data.get("add_number", False)),
                )
                for _ in range(count)
            ]
        else:
            results = [
                generate_password(
                    length=_clamp_int(data.get("length", 16), low=1, high=256),
                    lower=bool(data.get("lower", True)),
                    upper=bool(data.get("upper", True)),
                    digits=bool(data.get("digits", True)),
                    symbols=bool(data.get("symbols", True)),
                    avoid_ambiguous=bool(data.get("avoid_ambiguous", False)),
                )
                for _ in range(count)
            ]
    except GeneratorError as exc:
        return jsonify({"error": str(exc)}), 400

    return jsonify({"results": results})


def _clamp_int(value, *, low: int, high: int) -> int:
    try:
        n = int(value)
    except (TypeError, ValueError):
        n = low
    return max(low, min(high, n))
