"""
app/api — Flask REST API subpackage
-------------------------------------
Contains the :func:`~app.api.routes.create_dashboard_app` factory function
that builds the Flask application with all REST endpoints pre-registered.

Importing this subpackage does not start the server; call ``app.run()`` or
hand the app off to a WSGI server.
"""

from .routes import create_dashboard_app  # noqa: F401

__all__ = ["create_dashboard_app"]
