"""The reference manager's storage: one SQLite file."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from typing import Any

from ..manager import Claim

SCHEMA = """
CREATE TABLE IF NOT EXISTS claims (
    claim_id     TEXT PRIMARY KEY,
    commitment   TEXT NOT NULL,
    eui          TEXT NOT NULL,
    source       TEXT NOT NULL,
    board        TEXT,
    serial       TEXT,
    version      TEXT,
    iccid        TEXT,
    created_at   REAL NOT NULL,
    last_seen_at REAL,
    adopted_at   REAL,
    collected_at REAL,
    revoked_at   REAL
);
CREATE INDEX IF NOT EXISTS claims_eui ON claims (eui);
CREATE TABLE IF NOT EXISTS gateways (
    eui          TEXT PRIMARY KEY,
    name         TEXT,
    backhaul     TEXT,
    adopted_at   REAL NOT NULL,
    reported_at  REAL,
    facts        TEXT NOT NULL DEFAULT '{}',
    documents    TEXT NOT NULL DEFAULT '{}',
    broker_user  TEXT,
    tunnel_key   TEXT,
    tunnel_address TEXT
);
CREATE TABLE IF NOT EXISTS log (
    at      REAL NOT NULL,
    eui     TEXT,
    event   TEXT NOT NULL,
    detail  TEXT NOT NULL DEFAULT '{}'
);
"""

# A claim nobody adopts is dropped after this, so a label read once does
# not stay a way in forever.
CLAIM_DAYS = 90


class SqliteStore:
    def __init__(self, path: str):
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute('PRAGMA journal_mode=WAL')
        self.db.executescript(SCHEMA)
        self.lock = threading.Lock()

    def q(self, sql: str, args: tuple = ()) -> list[sqlite3.Row]:
        with self.lock:
            return self.db.execute(sql, args).fetchall()

    def one(self, sql: str, args: tuple = ()) -> sqlite3.Row | None:
        rows = self.q(sql, args)
        return rows[0] if rows else None

    # ── Store ───────────────────────────────────────────────────────────────

    def _claim(self, row: sqlite3.Row | None) -> Claim | None:
        if row is None:
            return None
        newest = self.one('SELECT claim_id FROM claims WHERE eui = ? AND adopted_at IS NOT NULL '
                          'AND revoked_at IS NULL ORDER BY adopted_at DESC LIMIT 1', (row['eui'],))
        return Claim(claim_id=row['claim_id'], eui=row['eui'], commitment=row['commitment'],
                     adopted=row['adopted_at'] is not None, collected_at=row['collected_at'],
                     revoked=row['revoked_at'] is not None,
                     current=bool(newest) and newest['claim_id'] == row['claim_id'], source=row['source'],
                     expired=row['created_at'] <= time.time() - CLAIM_DAYS * 86400)

    def claim(self, claim_id: str) -> Claim | None:
        return self._claim(self.one('SELECT * FROM claims WHERE claim_id = ?', (claim_id,)))

    def add_claim(self, claim_id: str, commitment: str, eui: str, *, source: str, board: str | None = None,
                  serial: str | None = None, version: str | None = None, iccid: str | None = None) -> None:
        now = time.time()
        self.q('INSERT INTO claims (claim_id, commitment, eui, source, board, serial, version, iccid, '
               'created_at, last_seen_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
               (claim_id, commitment, eui, source, board, serial, version, iccid, now,
                now if source == 'device' else None))

    def touch_claim(self, claim_id: str, iccid: str | None = None) -> None:
        self.q('UPDATE claims SET last_seen_at = ?, iccid = COALESCE(?, iccid) WHERE claim_id = ?',
               (time.time(), iccid, claim_id))

    def forget_quiet_claims(self, eui: str, quiet_seconds: int) -> None:
        self.q('DELETE FROM claims WHERE eui = ? AND adopted_at IS NULL '
               'AND (last_seen_at IS NULL OR last_seen_at < ?)', (eui, time.time() - quiet_seconds))

    def revoked(self, eui: str, commitment_prefix: str) -> bool:
        return self.one('SELECT 1 FROM claims WHERE eui = ? AND revoked_at IS NOT NULL '
                        'AND substr(commitment, 1, ?) = ?',
                        (eui, len(commitment_prefix), commitment_prefix)) is not None

    def set_commitment(self, claim_id: str, commitment: str) -> None:
        self.q('UPDATE claims SET commitment = ? WHERE claim_id = ?', (commitment, claim_id))

    def collected(self, claim_id: str) -> None:
        self.q('UPDATE claims SET collected_at = COALESCE(collected_at, ?) WHERE claim_id = ?',
               (time.time(), claim_id))

    def waiting_claim(self, eui: str) -> Claim | None:
        return self._claim(self.one(
            'SELECT * FROM claims WHERE eui = ? AND revoked_at IS NULL AND created_at > ? '
            'ORDER BY created_at DESC LIMIT 1', (eui, time.time() - CLAIM_DAYS * 86400)))

    def gateway(self, eui: str) -> dict | None:
        row = self.one('SELECT * FROM gateways WHERE eui = ?', (eui,))
        if row is None:
            return None
        return {**dict(row), 'facts': json.loads(row['facts']), 'documents': json.loads(row['documents'])}

    # ── the reference manager's own ─────────────────────────────────────────

    def claims(self) -> list[dict]:
        cutoff = time.time() - CLAIM_DAYS * 86400
        return [dict(r) for r in self.q('SELECT claim_id, eui, source, board, version, created_at, '
                                        'last_seen_at, adopted_at, collected_at FROM claims '
                                        'WHERE revoked_at IS NULL AND (adopted_at IS NOT NULL OR created_at > ?) '
                                        'ORDER BY created_at DESC', (cutoff,))]

    def adopt(self, claim_id: str, name: str | None) -> Claim | None:
        """Adopt a pending claim. A gateway adopted again keeps its row; every
        older claim of it is revoked, so only this one proves it."""
        claim = self.claim(claim_id)
        if claim is None or claim.revoked:
            return None
        now = time.time()
        with self.lock:
            self.db.execute('BEGIN')
            try:
                self.db.execute('UPDATE claims SET revoked_at = ? WHERE eui = ? AND claim_id <> ? '
                                'AND revoked_at IS NULL AND adopted_at IS NOT NULL', (now, claim.eui, claim_id))
                self.db.execute('UPDATE claims SET adopted_at = COALESCE(adopted_at, ?) WHERE claim_id = ?',
                                (now, claim_id))
                self.db.execute('INSERT INTO gateways (eui, name, adopted_at) VALUES (?, ?, ?) '
                                'ON CONFLICT (eui) DO UPDATE SET name = COALESCE(excluded.name, name)',
                                (claim.eui, name, now))
                self.db.execute('COMMIT')
            except Exception:
                self.db.execute('ROLLBACK')
                raise
        return self.claim(claim_id)

    def release(self, eui: str) -> bool:
        """Let a gateway go: its claims revoked, its row deleted. Its next two
        calls are answered `No such gateway.`, and it forgets this manager."""
        with self.lock:
            self.db.execute('BEGIN')
            try:
                self.db.execute('UPDATE claims SET revoked_at = ? WHERE eui = ? AND revoked_at IS NULL',
                                (time.time(), eui))
                gone = self.db.execute('DELETE FROM gateways WHERE eui = ?', (eui,)).rowcount
                self.db.execute('COMMIT')
            except Exception:
                self.db.execute('ROLLBACK')
                raise
        return bool(gone)

    def gateways(self) -> list[dict]:
        return [dict(r) for r in self.q('SELECT eui, name, backhaul, adopted_at, reported_at, tunnel_address '
                                        'FROM gateways ORDER BY adopted_at')]

    def save_report(self, eui: str, cleaned: dict, backhaul: str | None) -> None:
        held = self.gateway(eui) or {'facts': {}}
        merged = {**held['facts'], **cleaned}
        self.q('UPDATE gateways SET facts = ?, backhaul = ?, reported_at = ? WHERE eui = ?',
               (json.dumps(merged), backhaul, time.time(), eui))

    def save_document(self, eui: str, kind: str, document: Any) -> None:
        held = self.gateway(eui)
        if held is None:
            return
        held['documents'][kind] = document
        self.q('UPDATE gateways SET documents = ? WHERE eui = ?', (json.dumps(held['documents']), eui))

    def set(self, eui: str, **columns: Any) -> None:
        allowed = {'broker_user', 'tunnel_key', 'tunnel_address', 'name'}
        if not columns or set(columns) - allowed:
            raise ValueError('Not a column the reference manager sets.')
        assignments = ', '.join(f'{c} = ?' for c in columns)
        self.q(f'UPDATE gateways SET {assignments} WHERE eui = ?', (*columns.values(), eui))

    def tunnel_addresses(self) -> set[str]:
        return {r['tunnel_address'] for r in self.q('SELECT tunnel_address FROM gateways '
                                                    'WHERE tunnel_address IS NOT NULL')}

    def write_log(self, event: str, detail: dict, eui: str | None = None) -> None:
        self.q('INSERT INTO log (at, eui, event, detail) VALUES (?, ?, ?, ?)',
               (time.time(), eui or detail.get('eui'), event, json.dumps(detail)))

    def read_log(self, eui: str | None = None, limit: int = 200) -> list[dict]:
        if eui:
            rows = self.q('SELECT * FROM log WHERE eui = ? ORDER BY at DESC LIMIT ?', (eui, limit))
        else:
            rows = self.q('SELECT * FROM log ORDER BY at DESC LIMIT ?', (limit,))
        return [{**dict(r), 'detail': json.loads(r['detail'])} for r in rows]
