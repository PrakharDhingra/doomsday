"""Incident history and scored readings in SQLite."""

import sqlite3
import time

db = sqlite3.connect("history.db", check_same_thread=False)
db.row_factory = sqlite3.Row
db.executescript("""
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, ts REAL, device TEXT,
  incident INTEGER, stage TEXT, detail TEXT, simulated INTEGER);
CREATE TABLE IF NOT EXISTS samples(ts REAL, device TEXT, attack TEXT, flagged INTEGER);
""")


# Save one step of an incident.
def add(device, stage, detail, incident=None, simulated=False):
    with db:
        db.execute(
            "INSERT INTO events(ts,device,incident,stage,detail,simulated) "
            "VALUES(?,?,?,?,?,?)",
            (time.time(), device, incident, stage, detail, int(simulated)),
        )


# Save one scored reading, used by evaluate.py.
def reading(device, attack, flagged):
    with db:
        db.execute(
            "INSERT INTO samples VALUES(?,?,?,?)",
            (time.time(), device, attack, int(flagged)),
        )


# Number for a new incident.
def next_incident():
    return db.execute("SELECT COALESCE(MAX(incident),0)+1 FROM events").fetchone()[0]


# Latest events, newest first.
def recent(limit=80):
    rows = db.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,))
    return [dict(r) for r in rows]
