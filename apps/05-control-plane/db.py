import json
import sqlite3
import threading
from pathlib import Path
from typing import Optional

_LOCK = threading.Lock()
_DB_PATH: Optional[Path] = None


def init_db(db_path: Path, legacy_json: Optional[Path] = None) -> None:
    global _DB_PATH
    _DB_PATH = db_path
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with _LOCK:
        conn = sqlite3.connect(str(db_path), timeout=30)
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute(
                "CREATE TABLE IF NOT EXISTS app_state ("
                "id INTEGER PRIMARY KEY CHECK (id = 1), "
                "data TEXT NOT NULL)"
            )
            row = conn.execute("SELECT data FROM app_state WHERE id = 1").fetchone()
            if row is None:
                data = {}
                if legacy_json and legacy_json.exists():
                    try:
                        data = json.loads(legacy_json.read_text(encoding="utf-8"))
                    except Exception:
                        data = {}
                conn.execute(
                    "INSERT INTO app_state (id, data) VALUES (1, ?)",
                    (json.dumps(data, ensure_ascii=False),),
                )
            conn.commit()
        finally:
            conn.close()


def load_state() -> dict:
    if _DB_PATH is None:
        raise RuntimeError("SQLite no inicializado")
    with _LOCK:
        conn = sqlite3.connect(str(_DB_PATH), timeout=30)
        try:
            row = conn.execute("SELECT data FROM app_state WHERE id = 1").fetchone()
            return json.loads(row[0]) if row else {}
        finally:
            conn.close()


def save_state(state: dict) -> None:
    if _DB_PATH is None:
        raise RuntimeError("SQLite no inicializado")
    payload = json.dumps(state, ensure_ascii=False)
    with _LOCK:
        conn = sqlite3.connect(str(_DB_PATH), timeout=30)
        try:
            conn.execute(
                "INSERT INTO app_state (id, data) VALUES (1, ?) "
                "ON CONFLICT(id) DO UPDATE SET data = excluded.data",
                (payload,),
            )
            conn.commit()
        finally:
            conn.close()
