"""Ensure connections close even when handlers return early or raise."""

import psycopg2
from flask import g, has_request_context


def connect(config):
    """Open a database connection and, inside a web request, register it so it is closed when the
    request ends.
    """
    conn = psycopg2.connect(**config)
    if has_request_context():
        if not hasattr(g, "caveot_connections"):
            g.caveot_connections = []
        g.caveot_connections.append(conn)
    return conn


def close_connections(error=None):
    """Close every connection opened during the current web request."""
    for conn in g.pop("caveot_connections", []):
        if not conn.closed:
            conn.close()
