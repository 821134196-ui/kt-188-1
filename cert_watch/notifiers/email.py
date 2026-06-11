"""Email notification adapter.

SMTP-based email notifications with configurable server settings.
"""

import smtplib
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import Any, Dict, List

from .base import Notifier, NotificationResult, NotificationSeverity


class EmailNotifier(Notifier):
    """Email notification adapter using SMTP."""

    @property
    def name(self) -> str:
        return "email"

    def validate_config(self) -> bool:
        """Validate email configuration.

        Required keys:
            - smtp_host: SMTP server hostname
            - smtp_port: SMTP server port
            - username: SMTP username
            - password: SMTP password
            - from_addr: Sender email address
            - to_addrs: List of recipient email addresses
        """
        required = ["smtp_host", "smtp_port", "username", "password", "from_addr", "to_addrs"]
        for key in required:
            if key not in self.config:
                return False

        to_addrs = self.config.get("to_addrs", [])
        if not isinstance(to_addrs, list) or len(to_addrs) == 0:
            return False

        return True

    def send(
        self,
        subject: str,
        message: str,
        severity: NotificationSeverity,
    ) -> NotificationResult:
        """Send email notification via SMTP.

        Args:
            subject: Email subject.
            message: Email body (plain text).
            severity: Notification severity (affects subject prefix).

        Returns:
            NotificationResult with success status and details.
        """
        if not self.validate_config():
            return NotificationResult(
                success=False,
                notifier_name=self.name,
                message="Configuration validation failed",
                error="Missing required configuration fields",
            )

        try:
            severity_prefix = self._get_severity_prefix(severity)
            full_subject = f"{severity_prefix} {subject}" if severity_prefix else subject

            msg = MIMEMultipart()
            msg["From"] = self.config["from_addr"]
            msg["To"] = ", ".join(self.config["to_addrs"])
            msg["Subject"] = full_subject

            msg.attach(MIMEText(message, "plain"))

            use_tls = self.config.get("use_tls", True)
            smtp_host = self.config["smtp_host"]
            smtp_port = int(self.config["smtp_port"])
            username = self.config["username"]
            password = self.config["password"]

            if use_tls:
                server = smtplib.SMTP(smtp_host, smtp_port)
                server.starttls()
            else:
                server = smtplib.SMTP_SSL(smtp_host, smtp_port)

            try:
                server.login(username, password)
                text = msg.as_string()
                recipients = self.config["to_addrs"]
                server.sendmail(self.config["from_addr"], recipients, text)
            finally:
                server.quit()

            return NotificationResult(
                success=True,
                notifier_name=self.name,
                message=f"Email sent to {', '.join(self.config['to_addrs'])}",
            )

        except Exception as e:
            return NotificationResult(
                success=False,
                notifier_name=self.name,
                message="Failed to send email",
                error=str(e),
            )

    def _get_severity_prefix(self, severity: NotificationSeverity) -> str:
        """Get subject prefix based on severity."""
        prefixes = {
            NotificationSeverity.CRITICAL: "[CRITICAL]",
            NotificationSeverity.ERROR: "[ERROR]",
            NotificationSeverity.WARNING: "[WARNING]",
            NotificationSeverity.INFO: "[INFO]",
        }
        return prefixes.get(severity, "")
