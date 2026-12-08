from typing import Dict, Any, Optional
from storage.base import BaseStorage
from storage.memory_storage import MemoryStorage
from storage.sqlite_storage import SQLiteStorage

def get_storage(config: Optional[Dict[str, Any]] = None) -> BaseStorage:
    """Factory para obtener la instancia de almacenamiento según la configuración."""
    cfg = config or {}
    storage_cfg = cfg.get("storage", {})
    backend = storage_cfg.get("backend", "sqlite").lower()

    if backend == "memory":
        return MemoryStorage()
    elif backend == "sqlite":
        db_path = storage_cfg.get("sqlite", {}).get("db_path", "spearguard_local.db")
        return SQLiteStorage(db_path=db_path)
    else:
        # Por defecto usar SQLite local
        return SQLiteStorage()
