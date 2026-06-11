"""Data models for cert-watch."""

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from typing import List, Optional, Dict, Any


class AlertLevel(Enum):
    """Alert severity levels based on days until expiration."""
    OK = "ok"
    WARNING = "warning"
    DANGER = "danger"
    CRITICAL = "critical"
    ERROR = "error"
    EXPIRED = "expired"

    @property
    def color(self) -> str:
        """ANSI color code for terminal output."""
        colors = {
            AlertLevel.OK: "green",
            AlertLevel.WARNING: "yellow",
            AlertLevel.DANGER: "magenta",
            AlertLevel.CRITICAL: "red",
            AlertLevel.ERROR: "red",
            AlertLevel.EXPIRED: "red",
        }
        return colors[self]

    @property
    def exit_code(self) -> int:
        """Exit code for CI integration."""
        codes = {
            AlertLevel.OK: 0,
            AlertLevel.WARNING: 0,
            AlertLevel.DANGER: 1,
            AlertLevel.CRITICAL: 2,
            AlertLevel.ERROR: 3,
            AlertLevel.EXPIRED: 4,
        }
        return codes[self]


class NotificationSeverity(Enum):
    """Severity levels for notifications."""
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"
    CRITICAL = "critical"


@dataclass
class CertificateInfo:
    """Parsed certificate information."""
    domain: str
    subject: str
    issuer: str
    san: List[str]
    not_before: datetime
    not_after: datetime
    serial_number: str
    signature_algorithm: str
    version: int
    fingerprint: str
    chain_complete: bool
    chain_depth: int
    raw_cert: Optional[bytes] = None

    @property
    def days_until_expiry(self) -> int:
        """Calculate days remaining until expiration."""
        now = datetime.now()
        delta = self.not_after - now
        return delta.days

    @property
    def is_expired(self) -> bool:
        """Check if certificate is expired."""
        return self.days_until_expiry < 0

    def days_ago_issued(self) -> int:
        """Calculate days since certificate was issued."""
        now = datetime.now()
        delta = now - self.not_before
        return delta.days


@dataclass
class DomainConfig:
    """Domain configuration from config file or CSV."""
    host: str
    port: int = 443
    group: str = "default"
    tags: List[str] = field(default_factory=list)
    thresholds: Optional[Dict[str, int]] = None

    @property
    def display_name(self) -> str:
        return f"{self.host}:{self.port}"


@dataclass
class AlertThresholds:
    """Alert threshold configuration."""
    critical: int = 7
    danger: int = 14
    warning: int = 30

    def get_level(self, days: int) -> AlertLevel:
        """Determine alert level based on days until expiration."""
        if days < 0:
            return AlertLevel.EXPIRED
        if days <= self.critical:
            return AlertLevel.CRITICAL
        if days <= self.danger:
            return AlertLevel.DANGER
        if days <= self.warning:
            return AlertLevel.WARNING
        return AlertLevel.OK


@dataclass
class Alert:
    """Alert generated for a certificate check."""
    domain: str
    level: AlertLevel
    days_left: int
    not_after: datetime
    message: str
    certificate: CertificateInfo


@dataclass
class CheckResult:
    """Result of a single domain certificate check."""
    domain: DomainConfig
    certificate: Optional[CertificateInfo] = None
    error: Optional[str] = None
    alert: Optional[Alert] = None
    checked_at: datetime = field(default_factory=datetime.now)
    duration: timedelta = field(default_factory=lambda: timedelta(0))

    @property
    def success(self) -> bool:
        return self.error is None and self.certificate is not None


@dataclass
class CheckSummary:
    """Summary of a batch check run."""
    total: int = 0
    success: int = 0
    failed: int = 0
    expired: int = 0
    critical: int = 0
    danger: int = 0
    warning: int = 0
    ok: int = 0
    started_at: datetime = field(default_factory=datetime.now)
    completed_at: Optional[datetime] = None

    @property
    def exit_code(self) -> int:
        if self.expired > 0:
            return AlertLevel.EXPIRED.exit_code
        if self.critical > 0:
            return AlertLevel.CRITICAL.exit_code
        if self.danger > 0:
            return AlertLevel.DANGER.exit_code
        if self.failed > 0:
            return AlertLevel.ERROR.exit_code
        return 0

    def update(self, result: CheckResult) -> None:
        """Update summary with a check result."""
        self.total += 1
        if not result.success:
            self.failed += 1
            return

        self.success += 1
        if result.alert:
            level = result.alert.level
            if level == AlertLevel.EXPIRED:
                self.expired += 1
            elif level == AlertLevel.CRITICAL:
                self.critical += 1
            elif level == AlertLevel.DANGER:
                self.danger += 1
            elif level == AlertLevel.WARNING:
                self.warning += 1
            else:
                self.ok += 1
        else:
            self.ok += 1


@dataclass
class NotificationResult:
    """Result of a notification attempt."""
    success: bool
    notifier_name: str
    message: str = ""
    error: Optional[str] = None


@dataclass
class NotifierConfig:
    """Notification channel configuration."""
    type: str
    name: str
    enabled: bool = True
    config: Dict[str, Any] = field(default_factory=dict)
    min_severity: NotificationSeverity = NotificationSeverity.WARNING
    silence_until: Optional[datetime] = None
    domains: List[str] = field(default_factory=list)
    groups: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)

    def is_silenced(self) -> bool:
        """Check if notification is currently silenced."""
        if self.silence_until is None:
            return False
        return datetime.now() < self.silence_until

    def should_notify(self, result: CheckResult) -> bool:
        """Determine if this notifier should send notification for given result."""
        if not self.enabled or self.is_silenced():
            return False

        if result.alert is None:
            return False

        if self.domains and result.domain.host not in self.domains:
            return False

        if self.groups and result.domain.group not in self.groups:
            return False

        if self.tags:
            if not any(tag in result.domain.tags for tag in self.tags):
                return False

        return True


@dataclass
class AppConfig:
    """Main application configuration."""
    domains: List[DomainConfig] = field(default_factory=list)
    thresholds: AlertThresholds = field(default_factory=AlertThresholds)
    notifiers: List[NotifierConfig] = field(default_factory=list)
    concurrency: int = 5
    timeout: int = 10
    db_path: str = "cert_watch.db"
    config_path: Optional[str] = None
