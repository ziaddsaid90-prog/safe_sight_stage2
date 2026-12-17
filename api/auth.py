from __future__ import annotations

import json
import re
import secrets
import sqlite3
from datetime import datetime, timedelta
from pathlib import Path
from typing import Callable

import bcrypt
from fastapi import Depends, Header, HTTPException

IDLE_MINUTES = 30
RESET_TOKEN_MINUTES = 15

ROLE_PERMISSIONS: dict[str, list[str]] = {
    "project_manager": ["view_stats", "view_alerts", "view_users", "view_reports", "manage_users"],
    "hse": ["view_stats", "view_alerts", "check_image", "view_reports"],
    "site_engineer": ["view_stats", "view_alerts", "check_image"],
    "hr_manager": ["view_stats", "view_users"],
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    email         TEXT    NOT NULL UNIQUE,
    name          TEXT    NOT NULL,
    role          TEXT    NOT NULL,
    password_hash TEXT    NOT NULL,
    created_at    TEXT    NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    token       TEXT    PRIMARY KEY,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at  TEXT    NOT NULL,
    last_active TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_active ON sessions(last_active);
CREATE TABLE IF NOT EXISTS password_resets (
    token      TEXT    PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at TEXT    NOT NULL
);
"""


# Columns added after the first version. Accounts that already exist came from the seed list.
USER_COLUMNS = {
    "source": "TEXT NOT NULL DEFAULT 'seed'",       # seed: from SAFESIGHT_SEED_USERS / seed_users.json; app: added on the site
    "seed_hash": "TEXT",                             # hash of the seed password last applied (see _sync_users)
    "must_change": "INTEGER NOT NULL DEFAULT 0",     # 1: signed in with a temporary password, must pick a new one
    "disabled": "INTEGER NOT NULL DEFAULT 0",        # 1: cannot sign in
}
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
TEMP_ALPHABET = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # no 0/O, 1/l/I


def temporary_password() -> str:
    """Easy to read out or type: three groups of four, like Kq7m-P2xd-9Hfa."""
    return "-".join("".join(secrets.choice(TEMP_ALPHABET) for _ in range(4)) for _ in range(3))


def now() -> datetime:
    return datetime.now()


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("ascii")


def check_password(password: str, password_hash: str) -> bool:
    return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("ascii"))


def user_payload(row: sqlite3.Row) -> dict:
    return {"name": row["name"], "email": row["email"], "role": row["role"],
            "permissions": ROLE_PERMISSIONS.get(row["role"], []),
            "must_change_password": bool(row["must_change"])}


def read_seed_users(text: str, source: str) -> list:
    """The accounts list from seed_users.json or the SAFESIGHT_SEED_USERS setting on the host.

    That setting is typed by hand in a web form, so small slips are forgiven: one account without the [ ],
    and text pasted after the list (a second copy, a link) is ignored with a warning. Real mistakes stop the
    server with a message that says where; passwords are never printed."""
    text = text.strip()
    try:
        users, end = json.JSONDecoder().raw_decode(text)
    except json.JSONDecodeError as e:
        raise ValueError(f"{source}: the accounts are not valid JSON (line {e.lineno}, column {e.colno}: {e.msg}). "
                         'Expected: [{"email": ..., "password": ..., "name": ..., "role": ...}]') from None
    if text[end:].strip():
        print(f"{source}: ignored {len(text) - end} characters after the accounts list")
    if isinstance(users, dict):
        users = [users]
    if not isinstance(users, list) or not all(isinstance(u, dict) for u in users):
        raise ValueError(f"{source}: the accounts must be a list of objects")
    for u in users:
        missing = [k for k in ("email", "password", "name", "role") if not u.get(k)]
        if missing:
            raise ValueError(f"{source}: account {u.get('email', '?')!r} is missing {', '.join(missing)}")
    return users


class Auth:

    def __init__(self, connect: Callable[[], sqlite3.Connection], seed_file: Path):
        self.connect = connect
        with self.connect() as conn:
            conn.executescript(SCHEMA)
            have = {r["name"] for r in conn.execute("PRAGMA table_info(users)")}
            for column, kind in USER_COLUMNS.items():
                if column not in have:
                    conn.execute(f"ALTER TABLE users ADD COLUMN {column} {kind}")
            if seed_file.exists():
                self._sync_users(conn, seed_file)

    def _sync_users(self, conn: sqlite3.Connection, seed_file: Path) -> None:
        users = read_seed_users(seed_file.read_text(encoding="utf-8-sig"), seed_file.name)
        wanted = {}
        for u in users:
            if u["role"] not in ROLE_PERMISSIONS:
                raise ValueError(f"{seed_file.name}: unknown role {u['role']!r} for {u['email']}")
            wanted[u["email"].strip().lower()] = u

        # Only accounts from the seed list are kept in step with it; accounts added on the site are left alone.
        # The seed password is applied when the account is made and again only when the seed value itself
        # changes, so a password changed on the site is not undone by the next restart.
        existing = {r["email"]: r for r in conn.execute("SELECT * FROM users")}
        added = updated = removed = 0
        for email, u in wanted.items():
            row = existing.get(email)
            if row is None:
                hashed = hash_password(u["password"])
                conn.execute(
                    "INSERT INTO users (email, name, role, password_hash, created_at, source, seed_hash) "
                    "VALUES (?, ?, ?, ?, ?, 'seed', ?)",
                    (email, u["name"], u["role"], hashed, now().isoformat(timespec="seconds"), hashed),
                )
                added += 1
                continue
            new_seed_password = not row["seed_hash"] or not check_password(u["password"], row["seed_hash"])
            if (row["name"], row["role"], row["source"], row["disabled"]) != (u["name"], u["role"], "seed", 0) \
                    or new_seed_password:
                hashed = hash_password(u["password"]) if new_seed_password else None
                conn.execute(
                    "UPDATE users SET name = ?, role = ?, source = 'seed', disabled = 0, "
                    "password_hash = COALESCE(?, password_hash), seed_hash = COALESCE(?, seed_hash), "
                    "must_change = CASE WHEN ? IS NULL THEN must_change ELSE 0 END WHERE id = ?",
                    (u["name"], u["role"], hashed, hashed, hashed, row["id"]))
                if (new_seed_password and not check_password(u["password"], row["password_hash"])) \
                        or row["role"] != u["role"]:
                    conn.execute("DELETE FROM sessions WHERE user_id = ?", (row["id"],))
                updated += 1
        for email, row in existing.items():
            if email not in wanted and row["source"] == "seed":
                conn.execute("DELETE FROM sessions WHERE user_id = ?", (row["id"],))
                conn.execute("DELETE FROM password_resets WHERE user_id = ?", (row["id"],))
                conn.execute("DELETE FROM users WHERE id = ?", (row["id"],))
                removed += 1
        if added or updated or removed:
            print(f"Users synced from {seed_file.name}: {added} added, {updated} updated, {removed} removed")

    def login(self, email: str, password: str) -> dict:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE email = ?", (email.strip().lower(),)).fetchone()
            if row is None or not check_password(password, row["password_hash"]):
                raise HTTPException(status_code=401, detail="Wrong email or password")
            if row["disabled"]:
                raise HTTPException(status_code=403, detail="This account is turned off")
            token = secrets.token_urlsafe(32)
            stamp = now().isoformat(timespec="seconds")
            conn.execute("INSERT INTO sessions (token, user_id, created_at, last_active) VALUES (?, ?, ?, ?)",
                         (token, row["id"], stamp, stamp))
        return {"token": token, "user": user_payload(row)}

    def logout(self, token: str) -> None:
        with self.connect() as conn:
            conn.execute("DELETE FROM sessions WHERE token = ?", (token,))

    def user_for_token(self, token: str) -> sqlite3.Row:
        cutoff = (now() - timedelta(minutes=IDLE_MINUTES)).isoformat(timespec="seconds")
        with self.connect() as conn:
            conn.execute("DELETE FROM sessions WHERE last_active < ?", (cutoff,))
            row = conn.execute(
                "SELECT users.* FROM sessions JOIN users ON users.id = sessions.user_id "
                "WHERE token = ? AND users.disabled = 0",
                (token,),
            ).fetchone()
            if row is None:
                raise HTTPException(status_code=401, detail="Not signed in or session expired")
            conn.execute("UPDATE sessions SET last_active = ? WHERE token = ?",
                         (now().isoformat(timespec="seconds"), token))
        return row

    def create_reset_token(self, email: str) -> tuple[str, str] | None:
        """A one-time reset token and the account's name, or None for an unknown or turned-off account."""
        with self.connect() as conn:
            row = conn.execute("SELECT id, name FROM users WHERE email = ? AND disabled = 0",
                               (email.strip().lower(),)).fetchone()
            if row is None:
                return None
            token = secrets.token_urlsafe(32)
            expires = (now() + timedelta(minutes=RESET_TOKEN_MINUTES)).isoformat(timespec="seconds")
            conn.execute("INSERT INTO password_resets (token, user_id, expires_at) VALUES (?, ?, ?)",
                         (token, row["id"], expires))
        return token, row["name"]

    def reset_password(self, token: str, new_password: str) -> None:
        with self.connect() as conn:
            row = conn.execute("SELECT user_id, expires_at FROM password_resets WHERE token = ?", (token,)).fetchone()
            if row is None or row["expires_at"] < now().isoformat(timespec="seconds"):
                raise HTTPException(status_code=400, detail="Reset link is invalid or expired")
            conn.execute("UPDATE users SET password_hash = ?, must_change = 0 WHERE id = ?",
                         (hash_password(new_password), row["user_id"]))
            conn.execute("DELETE FROM password_resets WHERE user_id = ?", (row["user_id"],))
            conn.execute("DELETE FROM sessions WHERE user_id = ?", (row["user_id"],))

    def list_users(self, me: sqlite3.Row) -> list[dict]:
        with self.connect() as conn:
            rows = conn.execute("SELECT * FROM users ORDER BY id").fetchall()
        return [self._public(r, me) for r in rows]

    @staticmethod
    def _public(r: sqlite3.Row, me: sqlite3.Row) -> dict:
        return {"id": r["id"], "name": r["name"], "email": r["email"], "role": r["role"], "created_at": r["created_at"],
                "source": r["source"], "disabled": bool(r["disabled"]), "must_change_password": bool(r["must_change"]),
                "is_me": r["id"] == me["id"]}

    # ---- Managing accounts from the site (project managers) ----

    def _editable(self, conn: sqlite3.Connection, user_id: int, me: sqlite3.Row) -> sqlite3.Row:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="No such user")
        if row["id"] == me["id"]:
            raise HTTPException(status_code=400, detail="You cannot change your own account here")
        return row

    @staticmethod
    def _clean(name: str, role: str) -> tuple[str, str]:
        name = " ".join(name.split())
        if not name:
            raise HTTPException(status_code=422, detail="Name is required")
        if role not in ROLE_PERMISSIONS:
            raise HTTPException(status_code=422, detail="Unknown role")
        return name, role

    def add_user(self, name: str, email: str, role: str, me: sqlite3.Row) -> dict:
        name, role = self._clean(name, role)
        email = email.strip().lower()
        if not EMAIL_RE.match(email):
            raise HTTPException(status_code=422, detail="Email is not valid")
        password = temporary_password()
        with self.connect() as conn:
            if conn.execute("SELECT 1 FROM users WHERE email = ?", (email,)).fetchone():
                raise HTTPException(status_code=409, detail="This email already has an account")
            cur = conn.execute(
                "INSERT INTO users (email, name, role, password_hash, created_at, source, must_change) "
                "VALUES (?, ?, ?, ?, ?, 'app', 1)",
                (email, name, role, hash_password(password), now().isoformat(timespec="seconds")))
            row = conn.execute("SELECT * FROM users WHERE id = ?", (cur.lastrowid,)).fetchone()
        return {"user": self._public(row, me), "temporary_password": password}

    def update_user(self, user_id: int, me: sqlite3.Row, name: str | None = None, role: str | None = None,
                    disabled: bool | None = None) -> dict:
        with self.connect() as conn:
            row = self._editable(conn, user_id, me)
            if row["source"] == "seed" and (role not in (None, row["role"]) or disabled):
                raise HTTPException(status_code=400, detail="This account is set in the server settings")
            new_name, new_role = self._clean(row["name"] if name is None else name, role or row["role"])
            new_disabled = row["disabled"] if disabled is None else int(disabled)
            conn.execute("UPDATE users SET name = ?, role = ?, disabled = ? WHERE id = ?",
                         (new_name, new_role, new_disabled, user_id))
            if new_role != row["role"] or new_disabled:
                conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return self._public(row, me)

    def new_temporary_password(self, user_id: int, me: sqlite3.Row) -> dict:
        password = temporary_password()
        with self.connect() as conn:
            self._editable(conn, user_id, me)
            conn.execute("UPDATE users SET password_hash = ?, must_change = 1 WHERE id = ?",
                         (hash_password(password), user_id))
            conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
        return {"temporary_password": password}

    def delete_user(self, user_id: int, me: sqlite3.Row) -> None:
        with self.connect() as conn:
            row = self._editable(conn, user_id, me)
            if row["source"] == "seed":
                raise HTTPException(status_code=400, detail="This account is set in the server settings")
            conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
            conn.execute("DELETE FROM password_resets WHERE user_id = ?", (user_id,))
            conn.execute("DELETE FROM users WHERE id = ?", (user_id,))

    def change_password(self, me: sqlite3.Row, token: str, current: str, new: str) -> dict:
        if not check_password(current, me["password_hash"]):
            raise HTTPException(status_code=400, detail="The current password is wrong")
        if check_password(new, me["password_hash"]):
            raise HTTPException(status_code=400, detail="Choose a password different from the current one")
        with self.connect() as conn:
            conn.execute("UPDATE users SET password_hash = ?, must_change = 0 WHERE id = ?",
                         (hash_password(new), me["id"]))
            conn.execute("DELETE FROM sessions WHERE user_id = ? AND token != ?", (me["id"], token))
            row = conn.execute("SELECT * FROM users WHERE id = ?", (me["id"],)).fetchone()
        return user_payload(row)

    def current_user(self) -> Callable:
        def dependency(authorization: str = Header(default="")) -> sqlite3.Row:
            scheme, _, token = authorization.partition(" ")
            if scheme.lower() != "bearer" or not token:
                raise HTTPException(status_code=401, detail="Not signed in")
            return self.user_for_token(token)
        return dependency

    def require(self, permission: str) -> Callable:
        current = self.current_user()

        def dependency(user: sqlite3.Row = Depends(current)) -> sqlite3.Row:
            if permission not in ROLE_PERMISSIONS.get(user["role"], []):
                raise HTTPException(status_code=403, detail=f"Your role cannot {permission}")
            return user
        return dependency
