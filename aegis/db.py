import psycopg, pathlib
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from .config import settings

def connect(dsn=None):
    return psycopg.connect(dsn or settings.dsn, row_factory=dict_row, autocommit=False)

def J(v): return Jsonb(v)

def migrate(dsn=None):
    """Applies schema.sql (v1 baseline) and then migrations/NNN_*.sql in order, each exactly once. Returns True if anything was applied."""
    base = pathlib.Path(__file__).parent
    steps = [(1, (base / "schema.sql").read_text())] + [(int(p.name.split("_")[0]), p.read_text()) for p in sorted((base / "migrations").glob("[0-9]*_*.sql"))]
    applied_any = False
    with connect(dsn) as c:
        have = set()
        if c.execute("select to_regclass('public.schema_migrations') as t").fetchone()["t"]:
            have = {r["version"] for r in c.execute("select version from schema_migrations").fetchall()}
        for ver, sql in steps:
            if ver in have: continue
            c.execute(sql); c.execute("insert into schema_migrations(version) values (%s)", (ver,)); c.commit(); applied_any = True
    return applied_any

def reset(dsn=None):
    with connect(dsn) as c:
        c.execute("drop schema public cascade; create schema public;")
        c.commit()
    migrate(dsn)
