"""Slack notification adapter.

Sends notifications to Slack channels via webhooks or API.
"""

import json
from typing import Any, Dict

import requests

from .base import Notifier, NotificationResult, NotificationSeverity


class SlackNotifier(Notifier):
    """Slack notification adapter using webhooks."""

    @property
    def name(self) -> str:
        return "slack"

    def validate_config(self) -> bool:
        """Validate Slack configuration.

        Required keys:
            - webhook_url: Slack incoming webhook URL
        """
        webhook_url = self.config.get("webhook_url", "")
        if not webhook_url or not isinstance(webhook_url, str):
            return False

        if not webhook_url.startswith("https://hooks.slack.com/"):
            return False

        return True

    def send(
        self,
        subject: str,
        message: str,
        severity: NotificationSeverity,
    ) -> NotificationResult:
        """Send notification to Slack webhook.

        Args:
            subject: Notification title.
            message: Notification body.
            severity: Notification severity (affects color).

        Returns:
            NotificationResult with success status and details.
        """
        if not self.validate_config():
            return NotificationResult(
                success=False,
                notifier_name=self.name,
                message="Configuration validation failed",
                error="Missing or invalid webhook URL",
            )

        try:
            payload = self._build_payload(subject, message, severity)
            webhook_url = self.config["webhook_url"]
            timeout = self.config.get("timeout", 10)

            response = requests.post(
                webhook_url,
                data=json.dumps(payload),
                headers={"Content-Type": "application/json"},
                timeout=timeout,
            )

            if response.status_code == 200:
                return NotificationResult(
                    success=True,
                    notifier_name=self.name,
                    message="Slack notification sent successfully",
                )
            else:
                return NotificationResult(
                    success=False,
                    notifier_name=self.name,
                    message=f"Slack API returned status {response.status_code}",
                    error=response.text,
                )

        except requests.RequestException as e:
            return NotificationResult(
                success=False,
                notifier_name=self.name,
                message="Failed to send Slack notification",
                error=str(e),
            )
        except Exception as e:
            return NotificationResult(
                success=False,
                notifier_name=self.name,
                message="Unexpected error sending Slack notification",
                error=str(e),
            )

    def _build_payload(
        self,
        subject: str,
        message: str,
        severity: NotificationSeverity,
    ) -> Dict[str, Any]:
        """Build Slack webhook payload with attachment formatting."""
        color = self._get_severity_color(severity)
        username = self.config.get("username", "cert-watch")
        icon_emoji = self.config.get("icon_emoji", ":lock:")
        channel = self.config.get("channel")

        attachment = {
            "fallback": f"{subject}: {message[:100]}",
            "color": color,
            "title": subject,
            "text": message,
            "mrkdwn_in": ["text"],
        }

        payload: Dict[str, Any] = {
            "username": username,
            "icon_emoji": icon_emoji,
            "attachments": [attachment],
        }

        if channel:
            payload["channel"] = channel

        return payload

    def _get_severity_color(self, severity: NotificationSeverity) -> str:
        """Get Slack attachment color based on severity."""
        colors = {
            NotificationSeverity.CRITICAL: "danger",
            NotificationSeverity.ERROR: "danger",
            NotificationSeverity.WARNING: "warning",
            NotificationSeverity.INFO: "good",
        }
        return colors.get(severity, "#808080")
