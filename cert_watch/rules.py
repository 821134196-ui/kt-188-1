"""Alert rules and certificate checking engine for cert-watch.

Handles concurrent certificate checking, alert generation based on thresholds,
and result summarization.
"""

import asyncio
import concurrent.futures
from datetime import datetime, timedelta
from typing import Callable, List, Optional

from .certificate import fetch_certificate, CertificateError
from .models import (
    Alert,
    AlertLevel,
    AlertThresholds,
    AppConfig,
    CertificateInfo,
    CheckResult,
    CheckSummary,
    DomainConfig,
    NotificationSeverity,
)


class CheckEngine:
    """Engine for checking multiple domain certificates with concurrency control."""

    def __init__(
        self,
        config: AppConfig,
        progress_callback: Optional[Callable[[int, int, CheckResult], None]] = None,
    ):
        """Initialize the check engine.

        Args:
            config: Application configuration.
            progress_callback: Optional callback for progress updates.
                              Called with (completed, total, latest_result).
        """
        self.config = config
        self.progress_callback = progress_callback
        self._completed = 0

    def check_all(self) -> tuple[List[CheckResult], CheckSummary]:
        """Check all configured domains.

        Returns:
            Tuple of (list of check results, check summary).
        """
        return self.check_domains(self.config.domains)

    def check_domains(
        self,
        domains: List[DomainConfig],
    ) -> tuple[List[CheckResult], CheckSummary]:
        """Check a list of domains.

        Args:
            domains: List of domains to check.

        Returns:
            Tuple of (list of check results, check summary).
        """
        summary = CheckSummary(started_at=datetime.now())
        results: List[CheckResult] = []
        self._completed = 0

        if not domains:
            summary.completed_at = datetime.now()
            return results, summary

        concurrency = min(self.config.concurrency, len(domains))

        with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as executor:
            future_to_domain = {
                executor.submit(self._check_single, domain): domain
                for domain in domains
            }

            for future in concurrent.futures.as_completed(future_to_domain):
                domain = future_to_domain[future]
                try:
                    result = future.result()
                except Exception as e:
                    result = CheckResult(
                        domain=domain,
                        error=f"Unexpected error: {e}",
                    )

                results.append(result)
                summary.update(result)

                self._completed += 1
                if self.progress_callback:
                    self.progress_callback(self._completed, len(domains), result)

        summary.completed_at = datetime.now()

        results.sort(key=lambda r: (
            _result_sort_key(r),
            r.domain.display_name,
        ))

        return results, summary

    def _check_single(self, domain: DomainConfig) -> CheckResult:
        """Check a single domain's certificate.

        Args:
            domain: Domain configuration.

        Returns:
            CheckResult for the domain.
        """
        start_time = datetime.now()
        result = CheckResult(domain=domain)

        try:
            cert = fetch_certificate(
                domain=domain,
                timeout=self.config.timeout,
            )
            result.certificate = cert
            result.alert = _generate_alert(domain, cert, self.config.thresholds)
        except CertificateError as e:
            result.error = str(e)
            result.alert = _generate_error_alert(domain, str(e))
        except Exception as e:
            result.error = f"Unexpected error: {e}"
            result.alert = _generate_error_alert(domain, result.error)

        result.duration = datetime.now() - start_time
        result.checked_at = start_time

        return result


def _result_sort_key(result: CheckResult) -> int:
    """Sort key for check results (most severe first)."""
    if not result.success:
        return 0
    if result.alert is None:
        return 10
    level_order = {
        AlertLevel.EXPIRED: 1,
        AlertLevel.CRITICAL: 2,
        AlertLevel.DANGER: 3,
        AlertLevel.WARNING: 4,
        AlertLevel.OK: 5,
        AlertLevel.ERROR: 0,
    }
    return level_order.get(result.alert.level, 10)


def _generate_alert(
    domain: DomainConfig,
    cert: CertificateInfo,
    default_thresholds: AlertThresholds,
) -> Optional[Alert]:
    """Generate alert for a certificate based on thresholds.

    Args:
        domain: Domain configuration (may have custom thresholds).
        cert: Parsed certificate information.
        default_thresholds: Default alert thresholds.

    Returns:
        Alert object if applicable, None if certificate is OK and no thresholds defined.
    """
    thresholds = default_thresholds
    if domain.thresholds:
        try:
            thresholds = AlertThresholds(**domain.thresholds)
        except (TypeError, ValueError):
            thresholds = default_thresholds

    days_left = cert.days_until_expiry
    level = thresholds.get_level(days_left)

    if level == AlertLevel.OK:
        message = f"Certificate is valid for {days_left} more days"
    elif level == AlertLevel.WARNING:
        message = f"Certificate expires in {days_left} days (within {thresholds.warning} days)"
    elif level == AlertLevel.DANGER:
        message = f"Certificate expires in {days_left} days (within {thresholds.danger} days)"
    elif level == AlertLevel.CRITICAL:
        message = f"URGENT: Certificate expires in {days_left} days (within {thresholds.critical} days)"
    elif level == AlertLevel.EXPIRED:
        expired_days = abs(days_left)
        message = f"Certificate EXPIRED {expired_days} days ago"
    else:
        message = "Unknown certificate status"

    return Alert(
        domain=domain.display_name,
        level=level,
        days_left=days_left,
        not_after=cert.not_after,
        message=message,
        certificate=cert,
    )


def _generate_error_alert(domain: DomainConfig, error: str) -> Alert:
    """Generate an alert for a check failure.

    Args:
        domain: Domain configuration.
        error: Error message.

    Returns:
        Alert object with ERROR level.
    """
    return Alert(
        domain=domain.display_name,
        level=AlertLevel.ERROR,
        days_left=-1,
        not_after=datetime.now(),
        message=f"Check failed: {error}",
        certificate=None,
    )


def get_notification_severity(level: AlertLevel) -> NotificationSeverity:
    """Map AlertLevel to NotificationSeverity.

    Args:
        level: Alert level.

    Returns:
        Corresponding notification severity.
    """
    mapping = {
        AlertLevel.OK: NotificationSeverity.INFO,
        AlertLevel.WARNING: NotificationSeverity.WARNING,
        AlertLevel.DANGER: NotificationSeverity.ERROR,
        AlertLevel.CRITICAL: NotificationSeverity.CRITICAL,
        AlertLevel.ERROR: NotificationSeverity.ERROR,
        AlertLevel.EXPIRED: NotificationSeverity.CRITICAL,
    }
    return mapping.get(level, NotificationSeverity.WARNING)


def format_alert_message(alert: Alert) -> str:
    """Format alert for display.

    Args:
        alert: Alert object.

    Returns:
        Formatted alert message string.
    """
    expiry_str = alert.not_after.strftime("%Y-%m-%d %H:%M UTC")

    if alert.certificate:
        cert = alert.certificate
        return (
            f"[{alert.level.value.upper()}] {alert.domain}: "
            f"{alert.message}\n"
            f"  Expires: {expiry_str}\n"
            f"  Days left: {alert.days_left}\n"
            f"  Subject: {cert.subject}\n"
            f"  Issuer: {cert.issuer}\n"
            f"  Fingerprint: {cert.fingerprint}"
        )
    else:
        return (
            f"[{alert.level.value.upper()}] {alert.domain}: "
            f"{alert.message}"
        )


def build_notification_payload(
    results: List[CheckResult],
    summary: CheckSummary,
) -> tuple[str, str]:
    """Build email/subject and message body for notifications.

    Args:
        results: List of check results.
        summary: Check summary.

    Returns:
        Tuple of (subject, message_body).
    """
    alert_results = [r for r in results if r.alert and r.alert.level != AlertLevel.OK]

    if not alert_results:
        subject = "✅ All certificates are valid"
    elif summary.expired > 0:
        subject = f"🚨 CRITICAL: {summary.expired} certificate(s) EXPIRED"
    elif summary.critical > 0:
        subject = f"🔴 CRITICAL: {summary.critical} certificate(s) expiring soon"
    elif summary.danger > 0:
        subject = f"🟠 WARNING: {summary.danger} certificate(s) need attention"
    elif summary.warning > 0:
        subject = f"🟡 NOTICE: {summary.warning} certificate(s) approaching expiry"
    elif summary.failed > 0:
        subject = f"⚠️ {summary.failed} check(s) failed"
    else:
        subject = "✅ All certificates are valid"

    message_lines = [
        subject,
        "=" * 50,
        "",
        f"Check completed at: {summary.completed_at.strftime('%Y-%m-%d %H:%M:%S UTC') if summary.completed_at else 'N/A'}",
        f"Duration: {_format_duration(summary)}",
        "",
        "Summary:",
        f"  Total domains: {summary.total}",
        f"  Success: {summary.success}",
        f"  Failed: {summary.failed}",
        "",
    ]

    if summary.expired > 0:
        message_lines.append(f"  EXPIRED: {summary.expired}")
    if summary.critical > 0:
        message_lines.append(f"  Critical (<=7d): {summary.critical}")
    if summary.danger > 0:
        message_lines.append(f"  Danger (<=14d): {summary.danger}")
    if summary.warning > 0:
        message_lines.append(f"  Warning (<=30d): {summary.warning}")
    message_lines.append(f"  OK: {summary.ok}")
    message_lines.append("")

    if alert_results:
        message_lines.append("-" * 50)
        message_lines.append("Alerts:")
        message_lines.append("")

        for result in alert_results:
            if result.alert:
                message_lines.append(f"  • {result.domain.display_name}")
                message_lines.append(f"    Level: {result.alert.level.value.upper()}")
                message_lines.append(f"    Days left: {result.alert.days_left}")
                message_lines.append(f"    Expires: {result.alert.not_after.strftime('%Y-%m-%d')}")
                if result.certificate:
                    message_lines.append(f"    Issuer: {result.certificate.issuer}")
                message_lines.append("")

    return subject, "\n".join(message_lines)


def _format_duration(summary: CheckSummary) -> str:
    """Format check duration for display."""
    if summary.started_at and summary.completed_at:
        duration = summary.completed_at - summary.started_at
        total_seconds = int(duration.total_seconds())
        minutes, seconds = divmod(total_seconds, 60)
        if minutes > 0:
            return f"{minutes}m {seconds}s"
        return f"{seconds}s"
    return "N/A"


def filter_results_for_notification(
    results: List[CheckResult],
    min_severity: NotificationSeverity,
) -> List[CheckResult]:
    """Filter results to only those that meet minimum severity threshold.

    Args:
        results: List of check results.
        min_severity: Minimum severity to include.

    Returns:
        Filtered list of check results.
    """
    severity_order = {
        NotificationSeverity.INFO: 1,
        NotificationSeverity.WARNING: 2,
        NotificationSeverity.ERROR: 3,
        NotificationSeverity.CRITICAL: 4,
    }

    min_level = severity_order[min_severity]

    filtered = []
    for result in results:
        if result.alert is None:
            if min_severity == NotificationSeverity.INFO:
                filtered.append(result)
            continue

        severity = get_notification_severity(result.alert.level)
        if severity_order[severity] >= min_level:
            filtered.append(result)

    return filtered
