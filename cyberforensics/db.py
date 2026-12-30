import hashlib
import hmac
import secrets
import sqlite3
from datetime import datetime, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
 id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL COLLATE NOCASE,
 password TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('admin','analyst','viewer')),
 created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(
 signature TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 csrf TEXT NOT NULL, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS login_attempts(
 ip TEXT NOT NULL, ts INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS login_ip_time ON login_attempts(ip,ts);
CREATE TABLE IF NOT EXISTS cases(
 id INTEGER PRIMARY KEY, reference TEXT UNIQUE NOT NULL COLLATE NOCASE, title TEXT NOT NULL,
 lead TEXT NOT NULL, description TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open','review','closed')),
 created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS evidence(
 id INTEGER PRIMARY KEY, case_id INTEGER NOT NULL REFERENCES cases(id), filename TEXT NOT NULL,
 sha256 TEXT NOT NULL, size INTEGER NOT NULL CHECK(size>=0 AND size<=8388608), content BLOB NOT NULL,
 source TEXT NOT NULL, custodian TEXT NOT NULL, notes TEXT NOT NULL, acquired_at TEXT NOT NULL,
 registered_by TEXT NOT NULL, registered_at TEXT NOT NULL, UNIQUE(case_id,sha256));
CREATE TABLE IF NOT EXISTS journal(
 id INTEGER PRIMARY KEY, case_id INTEGER NOT NULL REFERENCES cases(id),
 seq INTEGER NOT NULL, timestamp TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
 evidence_id INTEGER REFERENCES evidence(id), details TEXT NOT NULL, previous_hash TEXT NOT NULL, entry_hash TEXT NOT NULL,
 UNIQUE(case_id,seq));
CREATE INDEX IF NOT EXISTS journal_evidence ON journal(evidence_id,seq);
CREATE TRIGGER IF NOT EXISTS evidence_no_update BEFORE UPDATE ON evidence BEGIN SELECT RAISE(ABORT,'Evidence is immutable'); END;
CREATE TRIGGER IF NOT EXISTS evidence_no_delete BEFORE DELETE ON evidence BEGIN SELECT RAISE(ABORT,'Evidence is immutable'); END;
CREATE TRIGGER IF NOT EXISTS journal_no_update BEFORE UPDATE ON journal BEGIN SELECT RAISE(ABORT,'Journal is append-only'); END;
CREATE TRIGGER IF NOT EXISTS journal_no_delete BEFORE DELETE ON journal BEGIN SELECT RAISE(ABORT,'Journal is append-only'); END;
CREATE TABLE IF NOT EXISTS audit(
 id INTEGER PRIMARY KEY, timestamp TEXT NOT NULL, actor TEXT NOT NULL,
 action TEXT NOT NULL, detail TEXT NOT NULL);
"""

def utc():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

def connect(path):
    c = sqlite3.connect(path, timeout=10)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    c.execute("PRAGMA busy_timeout=10000")
    return c

def init(path):
    c = connect(path)
    try:
        c.execute("PRAGMA journal_mode=WAL")
        c.executescript(SCHEMA)
        c.commit()
    finally:
        c.close()

def hash_secret(secret):
    return hashlib.sha256(secret.encode()).hexdigest()

def hash_password(password):
    salt = secrets.token_hex(16)
    value = hashlib.pbkdf2_hmac("sha256",password.encode(),bytes.fromhex(salt),600000).hex()
    return f"pbkdf2_sha256$600000${salt}${value}"

def verify_password(password, encoded):
    try:
        _, rounds, salt, expected = encoded.split("$")
        actual = hashlib.pbkdf2_hmac("sha256",password.encode(),bytes.fromhex(salt),int(rounds)).hex()
        return hmac.compare_digest(actual,expected)
    except (ValueError, TypeError):
        return False

def audit(c, actor, action, detail):
    c.execute("INSERT INTO audit(timestamp,actor,action,detail) VALUES(?,?,?,?)",
              (utc(),actor,action,detail))

def rows(c, sql, args=()):
    return [dict(r) for r in c.execute(sql,args)]
