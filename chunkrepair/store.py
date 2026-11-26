"""SQLite transactions and deterministic views shared by CLI and replay."""
from contextlib import contextmanager
from pathlib import Path
import sqlite3


BASE_SCHEMA = """
CREATE TABLE IF NOT EXISTS command_journal (
    seq INTEGER PRIMARY KEY,
    command_id TEXT NOT NULL UNIQUE,
    raw_input TEXT NOT NULL,
    outcome TEXT NOT NULL,
    input_chain TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS journal_head (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    last_seq INTEGER NOT NULL,
    input_chain TEXT NOT NULL
);
INSERT OR IGNORE INTO journal_head VALUES (1, 0, 'genesis');
"""
SCHEMA = Path(__file__).with_name("schema.sql")
BOOKS = {"command_journal", "journal_head"}


def connect(path):
    database = sqlite3.connect(path, isolation_level=None)
    database.row_factory = sqlite3.Row
    database.execute("PRAGMA foreign_keys = ON")
    database.execute("PRAGMA busy_timeout = 5000")
    return database


def initialize(database):
    database.executescript(BASE_SCHEMA + SCHEMA.read_text(encoding="utf-8"))


@contextmanager
def transaction(database, write=False):
    database.execute("BEGIN IMMEDIATE" if write else "BEGIN")
    try:
        yield
    except BaseException:
        database.rollback()
        raise
    else:
        database.commit()


def row(database, query, *parameters):
    return database.execute(query, parameters).fetchone()


def rows(database, query, *parameters):
    return [dict(record) for record in database.execute(query, parameters)]


def projection_names(database):
    names = database.execute("SELECT name FROM sqlite_schema WHERE type='table' ORDER BY name")
    return [r['name'] for r in names if r['name'] not in BOOKS and not r['name'].startswith('sqlite_')]


def snapshot(database, table):
    if table not in projection_names(database):
        raise ValueError(f"Unknown business projection: {table}")
    columns = database.execute(f'PRAGMA table_info("{table}")').fetchall()
    order = ', '.join('"' + item['name'] + '"' for item in columns)
    return rows(database, f'SELECT * FROM "{table}" ORDER BY {order}')
