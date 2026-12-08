import json
import sqlite3
from datetime import datetime
from typing import Tuple, Optional, Dict, Any, List
from storage.base import BaseStorage

class SQLiteStorage(BaseStorage):
    """Almacenamiento persistente embebido en SQLite (Ideal para herramienta individual)."""

    def __init__(self, db_path: str = "spearguard_local.db"):
        self.db_path = db_path
        self._init_db()

    def _get_connection(self):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self):
        with self._get_connection() as conn:
            cur = conn.cursor()
            # Tabla de mensajes analizados
            cur.execute("""
                CREATE TABLE IF NOT EXISTS mensajes (
                    hash TEXT PRIMARY KEY,
                    texto TEXT,
                    idioma TEXT,
                    cliente_id TEXT,
                    mensaje_id INTEGER,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            # Tabla de resultados de análisis
            cur.execute("""
                CREATE TABLE IF NOT EXISTS analisis (
                    hash TEXT PRIMARY KEY,
                    riesgo REAL,
                    clasificacion TEXT,
                    ia_clase TEXT,
                    similitud REAL,
                    indicadores TEXT,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY(hash) REFERENCES mensajes(hash)
                )
            """)
            # Tabla de banco de vectores de patrones delictivos
            cur.execute("""
                CREATE TABLE IF NOT EXISTS patrones_vectores (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    texto TEXT,
                    categoria TEXT,
                    label INTEGER DEFAULT 1,
                    embedding_json TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            # Tabla de retroalimentación humana / feedback
            cur.execute("""
                CREATE TABLE IF NOT EXISTS retroalimentacion (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    texto TEXT,
                    etiqueta_real INTEGER,
                    categoria TEXT,
                    reportado_por TEXT,
                    mensaje_id INTEGER,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            conn.commit()

    def check_memory(self, hash_str: str) -> Tuple[bool, float]:
        with self._get_connection() as conn:
            cur = conn.cursor()
            cur.execute("SELECT riesgo FROM analisis WHERE hash = ?", (hash_str,))
            row = cur.fetchone()
            if row:
                return True, float(row["riesgo"])
        return False, 0.0

    def save_analysis(
        self,
        hash_str: str,
        texto: str,
        resultado: Dict[str, Any],
        cliente_id: Optional[str] = None,
        mensaje_id: Optional[int] = None,
        idioma: str = "es"
    ) -> None:
        indicadores_str = ",".join(resultado.get("indicadores", []))
        with self._get_connection() as conn:
            cur = conn.cursor()
            cur.execute("""
                INSERT INTO mensajes (hash, texto, idioma, cliente_id, mensaje_id)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(hash) DO UPDATE SET
                    texto = excluded.texto,
                    idioma = excluded.idioma,
                    cliente_id = excluded.cliente_id,
                    mensaje_id = excluded.mensaje_id
            """, (hash_str, texto, idioma, cliente_id, mensaje_id))

            cur.execute("""
                INSERT INTO analisis (hash, riesgo, clasificacion, ia_clase, similitud, indicadores)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(hash) DO UPDATE SET
                    riesgo = excluded.riesgo,
                    clasificacion = excluded.clasificacion,
                    ia_clase = excluded.ia_clase,
                    similitud = excluded.similitud,
                    indicadores = excluded.indicadores,
                    updated_at = CURRENT_TIMESTAMP
            """, (
                hash_str,
                float(resultado.get("riesgo", 0.0)),
                resultado.get("clasificacion", "legit"),
                resultado.get("ia_clase", "LABEL_0"),
                float(resultado.get("similitud_semantica", 0.0)),
                indicadores_str
            ))
            conn.commit()

    def add_pattern(
        self,
        texto: str,
        categoria: str,
        embedding: List[float],
        label: int = 1
    ) -> None:
        embedding_json = json.dumps(embedding)
        with self._get_connection() as conn:
            cur = conn.cursor()
            cur.execute("""
                INSERT INTO patrones_vectores (texto, categoria, label, embedding_json)
                VALUES (?, ?, ?, ?)
            """, (texto, categoria, label, embedding_json))
            conn.commit()

    def get_patterns(self) -> List[Dict[str, Any]]:
        patterns = []
        with self._get_connection() as conn:
            cur = conn.cursor()
            cur.execute("SELECT texto, categoria, label, embedding_json FROM patrones_vectores")
            for row in cur.fetchall():
                try:
                    emb = json.loads(row["embedding_json"])
                except Exception:
                    emb = []
                patterns.append({
                    "texto": row["texto"],
                    "categoria": row["categoria"],
                    "label": row["label"],
                    "embedding": emb
                })
        return patterns

    def save_feedback(
        self,
        texto: str,
        etiqueta_real: int,
        categoria: str = "reportado",
        reportado_por: str = "usuario",
        mensaje_id: Optional[int] = None
    ) -> None:
        with self._get_connection() as conn:
            cur = conn.cursor()
            cur.execute("""
                INSERT INTO retroalimentacion (texto, etiqueta_real, categoria, reportado_por, mensaje_id)
                VALUES (?, ?, ?, ?, ?)
            """, (texto, etiqueta_real, categoria, reportado_por, mensaje_id))
            conn.commit()

    def get_training_samples(self) -> List[Dict[str, Any]]:
        samples = []
        with self._get_connection() as conn:
            cur = conn.cursor()
            # Unir retroalimentación con mensajes existentes
            cur.execute("""
                SELECT texto, etiqueta_real as label, categoria FROM retroalimentacion
                UNION ALL
                SELECT m.texto, 
                       CASE WHEN a.riesgo > 0.6 THEN 1 ELSE 0 END as label,
                       'analisis_previo' as categoria
                FROM mensajes m
                JOIN analisis a ON m.hash = a.hash
                WHERE m.texto IS NOT NULL AND m.texto != ''
            """)
            for row in cur.fetchall():
                samples.append({
                    "texto": row["texto"],
                    "label": row["label"],
                    "categoria": row["categoria"]
                })
        return samples
