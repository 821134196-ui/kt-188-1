"""SQLite-based historical storage for cert-watch.

Stores check history, tracks expiration trends, and detects certificate changes.
"""

import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Dict, Iterator, List, Optional, Tuple

from .models import (
    AlertLevel,
    CertificateInfo,
    CheckResult,
    CheckSummary,
    DomainConfig,
)


@dataclass
class HistoryRecord:
    """Historical record of a single check."""
    id: int
    check_run_id: int
    domain: str
    port: int
    group: str
    tags: str
    subject: str
    issuer: str
    san: str
    not_before: datetime
    not_after: datetime
    serial_number: str
    fingerprint: str
    signature_algorithm: str
    days_left: int
    alert_level: str
    error: Optional[str]
    checked_at: datetime


@dataclass
class CheckRun:
    """Represents a complete check run."""
    id: int
    started_at: datetime
    completed_at: datetime
    total_domains: int
    success_count: int
    failed_count: int
    expired_count: int
    critical_count: int
    danger_count: int
    warning_count: int
    ok_count: int
    exit_code: int


@dataclass
class TrendData:
    """Trend data for a domain over time."""
    domain: str
    dates: List[datetime]
    days_left: List[int]
    alert_levels: List[str]


@dataclass
class CertificateChange:
    """Detected certificate change for a domain."""
    domain: str
    old_fingerprint: str
    new_fingerprint: str
    old_not_after: datetime
    new_not_after: datetime
    old_issuer: str
    new_issuer: str
    detected_at: datetime


class Storage:
    """SQLite storage for certificate check history."""

    def __init__(self, db_path: str = "cert_watch.db"):
        """Initialize storage.

        Args:
            db_path: Path to SQLite database file.
        """
        self.db_path = db_path
        self._init_db()

    @contextmanager
    def _get_conn(self) -> Iterator[sqlite3.Connection]:
        """Get a database connection with proper settings."""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_db(self) -> None:
        """Initialize database tables if they don't exist."""
        with self._get_conn() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS check_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    started_at TEXT NOT NULL,
                    completed_at TEXT NOT NULL,
                    total_domains INTEGER NOT NULL,
                    success_count INTEGER NOT NULL,
                    failed_count INTEGER NOT NULL,
                    expired_count INTEGER NOT NULL,
                    critical_count INTEGER NOT NULL,
                    danger_count INTEGER NOT NULL,
                    warning_count INTEGER NOT NULL,
                    ok_count INTEGER NOT NULL,
                    exit_code INTEGER NOT NULL
                )
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    check_run_id INTEGER NOT NULL,
                    domain TEXT NOT NULL,
                    port INTEGER NOT NULL,
                    group_name TEXT NOT NULL,
                    tags TEXT,
                    subject TEXT,
                    issuer TEXT,
                    san TEXT,
                    not_before TEXT,
                    not_after TEXT,
                    serial_number TEXT,
                    fingerprint TEXT,
                    signature_algorithm TEXT,
                    days_left INTEGER,
                    alert_level TEXT,
                    error TEXT,
                    checked_at TEXT NOT NULL,
                    FOREIGN KEY (check_run_id) REFERENCES check_runs(id) ON DELETE CASCADE
                )
            """)

            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_history_domain 
                ON history(domain, checked_at DESC)
            """)

            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_history_fingerprint 
                ON history(domain, fingerprint)
            """)

            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_history_alert 
                ON history(alert_level, checked_at DESC)
            """)

    def save_check_run(
        self,
        results: List[CheckResult],
        summary: CheckSummary,
    ) -> int:
        """Save a complete check run with all results.

        Args:
            results: List of check results.
            summary: Check summary.

        Returns:
            ID of the created check run.
        """
        with self._get_conn() as conn:
            cursor = conn.execute(
                """
                INSERT INTO check_runs (
                    started_at, completed_at, total_domains, success_count,
                    failed_count, expired_count, critical_count, danger_count,
                    warning_count, ok_count, exit_code
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    summary.started_at.isoformat(),
                    summary.completed_at.isoformat() if summary.completed_at else datetime.now().isoformat(),
                    summary.total,
                    summary.success,
                    summary.failed,
                    summary.expired,
                    summary.critical,
                    summary.danger,
                    summary.warning,
                    summary.ok,
                    summary.exit_code,
                ),
            )

            check_run_id = cursor.lastrowid

            for result in results:
                self._save_result(conn, check_run_id, result)

            return check_run_id

    def _save_result(
        self,
        conn: sqlite3.Connection,
        check_run_id: int,
        result: CheckResult,
    ) -> None:
        """Save a single check result."""
        cert = result.certificate
        alert = result.alert

        if cert:
            san_str = ",".join(cert.san) if cert.san else ""
            not_before = cert.not_before.isoformat()
            not_after = cert.not_after.isoformat()
            serial = cert.serial_number
            fingerprint = cert.fingerprint
            signature_algorithm = cert.signature_algorithm
            subject = cert.subject
            issuer = cert.issuer
        else:
            san_str = ""
            not_before = None
            not_after = None
            serial = None
            fingerprint = None
            signature_algorithm = None
            subject = None
            issuer = None

        days_left = alert.days_left if alert else None
        alert_level = alert.level.value if alert else None

        tags_str = ",".join(result.domain.tags) if result.domain.tags else ""

        conn.execute(
            """
            INSERT INTO history (
                check_run_id, domain, port, group_name, tags,
                subject, issuer, san, not_before, not_after,
                serial_number, fingerprint, signature_algorithm,
                days_left, alert_level, error, checked_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                check_run_id,
                result.domain.host,
                result.domain.port,
                result.domain.group,
                tags_str,
                subject,
                issuer,
                san_str,
                not_before,
                not_after,
                serial,
                fingerprint,
                signature_algorithm,
                days_left,
                alert_level,
                result.error,
                result.checked_at.isoformat(),
            ),
        )

    def get_domain_history(
        self,
        domain: str,
        limit: int = 30,
    ) -> List[HistoryRecord]:
        """Get check history for a specific domain.

        Args:
            domain: Domain name.
            limit: Maximum number of records to return.

        Returns:
            List of history records, most recent first.
        """
        with self._get_conn() as conn:
            rows = conn.execute(
                """
                SELECT * FROM history 
                WHERE domain = ? 
                ORDER BY checked_at DESC 
                LIMIT ?
                """,
                (domain, limit),
            ).fetchall()

            return [self._row_to_history(row) for row in rows]

    def get_recent_runs(self, limit: int = 10) -> List[CheckRun]:
        """Get recent check runs.

        Args:
            limit: Maximum number of runs to return.

        Returns:
            List of check runs, most recent first.
        """
        with self._get_conn() as conn:
            rows = conn.execute(
                """
                SELECT * FROM check_runs 
                ORDER BY completed_at DESC 
                LIMIT ?
                """,
                (limit,),
            ).fetchall()

            return [self._row_to_check_run(row) for row in rows]

    def get_trend(
        self,
        domain: str,
        days: int = 90,
    ) -> TrendData:
        """Get expiration trend data for a domain.

        Args:
            domain: Domain name.
            days: Number of days of history to include.

        Returns:
            TrendData with dates and days_left values.
        """
        cutoff = datetime.now() - timedelta(days=days)

        with self._get_conn() as conn:
            rows = conn.execute(
                """
                SELECT checked_at, days_left, alert_level 
                FROM history 
                WHERE domain = ? AND checked_at >= ?
                ORDER BY checked_at ASC
                """,
                (domain, cutoff.isoformat()),
            ).fetchall()

            dates = []
            days_left = []
            alert_levels = []

            for row in rows:
                dates.append(datetime.fromisoformat(row["checked_at"]))
                days_left.append(row["days_left"] if row["days_left"] is not None else -1)
                alert_levels.append(row["alert_level"] or "unknown")

            return TrendData(
                domain=domain,
                dates=dates,
                days_left=days_left,
                alert_levels=alert_levels,
            )

    def detect_changes(
        self,
        results: List[CheckResult],
        lookback_days: int = 30,
    ) -> List[CertificateChange]:
        """Detect certificate changes (renewals) by comparing fingerprints.

        Args:
            results: Current check results.
            lookback_days: Number of days to look back for previous certificates.

        Returns:
            List of detected certificate changes.
        """
        cutoff = datetime.now() - timedelta(days=lookback_days)
        changes: List[CertificateChange] = []

        with self._get_conn() as conn:
            for result in results:
                if not result.success or not result.certificate:
                    continue

                cert = result.certificate
                current_fingerprint = cert.fingerprint

                row = conn.execute(
                    """
                    SELECT fingerprint, not_after, issuer, checked_at
                    FROM history 
                    WHERE domain = ? AND fingerprint != ? AND checked_at >= ?
                    ORDER BY checked_at DESC
                    LIMIT 1
                    """,
                    (result.domain.host, current_fingerprint, cutoff.isoformat()),
                ).fetchone()

                if row and row["fingerprint"]:
                    old_not_after = datetime.fromisoformat(row["not_after"]) if row["not_after"] else datetime.min
                    changes.append(
                        CertificateChange(
                            domain=result.domain.host,
                            old_fingerprint=row["fingerprint"],
                            new_fingerprint=current_fingerprint,
                            old_not_after=old_not_after,
                            new_not_after=cert.not_after,
                            old_issuer=row["issuer"] or "Unknown",
                            new_issuer=cert.issuer,
                            detected_at=datetime.now(),
                        )
                    )

        return changes

    def get_all_domains(self, limit: int = 1000) -> List[str]:
        """Get all unique domains from history.

        Args:
            limit: Maximum number of domains to return.

        Returns:
            List of unique domain names.
        """
        with self._get_conn() as conn:
            rows = conn.execute(
                """
                SELECT DISTINCT domain 
                FROM history 
                ORDER BY domain 
                LIMIT ?
                """,
                (limit,),
            ).fetchall()

            return [row["domain"] for row in rows]

    def get_expiring_domains(
        self,
        alert_level: Optional[AlertLevel] = None,
        limit: int = 100,
    ) -> List[HistoryRecord]:
        """Get domains with certificates expiring soon (from latest check).

        Args:
            alert_level: Filter by specific alert level. If None, returns all non-OK.
            limit: Maximum number of records.

        Returns:
            List of history records for expiring domains.
        """
        latest_run = self.get_recent_runs(1)
        if not latest_run:
            return []

        check_run_id = latest_run[0].id
        levels: List[str] = []

        if alert_level:
            levels = [alert_level.value]
        else:
            levels = [
                AlertLevel.EXPIRED.value,
                AlertLevel.CRITICAL.value,
                AlertLevel.DANGER.value,
                AlertLevel.WARNING.value,
            ]

        placeholders = ",".join("?" * len(levels))

        with self._get_conn() as conn:
            rows = conn.execute(
                f"""
                SELECT * FROM history 
                WHERE check_run_id = ? AND alert_level IN ({placeholders})
                ORDER BY days_left ASC
                LIMIT ?
                """,
                (check_run_id, *levels, limit),
            ).fetchall()

            return [self._row_to_history(row) for row in rows]

    def get_run_results(self, run_id: int) -> List[HistoryRecord]:
        """Get all results for a specific check run.

        Args:
            run_id: Check run ID.

        Returns:
            List of history records for the run.
        """
        with self._get_conn() as conn:
            rows = conn.execute(
                """
                SELECT * FROM history 
                WHERE check_run_id = ? 
                ORDER BY alert_level, domain
                """,
                (run_id,),
            ).fetchall()

            return [self._row_to_history(row) for row in rows]

    def prune(self, days: int = 365) -> int:
        """Delete old records.

        Args:
            days: Keep records from this many days.

        Returns:
            Number of records deleted.
        """
        cutoff = datetime.now() - timedelta(days=days)

        with self._get_conn() as conn:
            result = conn.execute(
                """
                DELETE FROM history 
                WHERE checked_at < ?
                """,
                (cutoff.isoformat(),),
            )
            return result.rowcount

    def _row_to_history(self, row: sqlite3.Row) -> HistoryRecord:
        """Convert a database row to HistoryRecord."""
        return HistoryRecord(
            id=row["id"],
            check_run_id=row["check_run_id"],
            domain=row["domain"],
            port=row["port"],
            group=row["group_name"],
            tags=row["tags"] or "",
            subject=row["subject"] or "",
            issuer=row["issuer"] or "",
            san=row["san"] or "",
            not_before=datetime.fromisoformat(row["not_before"]) if row["not_before"] else datetime.min,
            not_after=datetime.fromisoformat(row["not_after"]) if row["not_after"] else datetime.min,
            serial_number=row["serial_number"] or "",
            fingerprint=row["fingerprint"] or "",
            signature_algorithm=row["signature_algorithm"] or "",
            days_left=row["days_left"] if row["days_left"] is not None else -1,
            alert_level=row["alert_level"] or "",
            error=row["error"],
            checked_at=datetime.fromisoformat(row["checked_at"]),
        )

    def _row_to_check_run(self, row: sqlite3.Row) -> CheckRun:
        """Convert a database row to CheckRun."""
        return CheckRun(
            id=row["id"],
            started_at=datetime.fromisoformat(row["started_at"]),
            completed_at=datetime.fromisoformat(row["completed_at"]),
            total_domains=row["total_domains"],
            success_count=row["success_count"],
            failed_count=row["failed_count"],
            expired_count=row["expired_count"],
            critical_count=row["critical_count"],
            danger_count=row["danger_count"],
            warning_count=row["warning_count"],
            ok_count=row["ok_count"],
            exit_code=row["exit_code"],
        )
