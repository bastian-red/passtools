"""Flask application factory for the passtools web interface."""

from __future__ import annotations

from flask import Flask
from flask.json.provider import DefaultJSONProvider

from .routes import bp


def create_app(config: dict | None = None) -> Flask:
    """Create and configure the Flask app.

    Args:
        config: optional mapping merged into ``app.config`` (used by tests).
    """
    app = Flask(__name__)
    app.config.update(
        MAX_CONTENT_LENGTH=16 * 1024,  # passwords are short; cap request size.
    )
    # Preserve insertion order in JSON responses (Flask 3.x API).
    if isinstance(app.json, DefaultJSONProvider):
        app.json.sort_keys = False
    if config:
        app.config.update(config)

    app.register_blueprint(bp)
    return app


# Importable target for `flask --app passtools.web:app run`.
app = create_app()
