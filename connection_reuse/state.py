"""Canonical JSON and SQLite row access."""
import hashlib
import json


def encode(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, allow_nan=False,
                      separators=(",", ":"))


def digest(value):
    return hashlib.sha256(encode(value).encode("utf-8")).hexdigest()


def rows(connection, query, parameters=()):
    return [dict(row) for row in connection.execute(query, parameters)]


def one(connection, query, parameters=()):
    row = connection.execute(query, parameters).fetchone()
    return dict(row) if row else None
