"""Generic Webhook notification adapter.

Sends notifications to arbitrary HTTP webhooks with configurable payload format.
"""

import json
from typing import Any, Dict, Optional

import requests

from .base import Notifier, NotificationResult, NotificationSeverity


class WebhookNotifier(Notifier):
    """Generic HTTP webhook notification adapter."""

    @property
    def name(self) -> str:
        return "webhook"

    def validate_config(self) -> bool:
        """Validate webhook configuration.

        Required keys:
            - url: Webhook URL to POST to

        Optional keys:
            - method: HTTP method (default: POST)
            - headers: Custom HTTP headers
            - timeout: Request timeout in seconds
            - template: Custom payload template
        """
        url = self.config.get("url", "")
        if not url or not isinstance(url, str):
            return False

        if not url.startswith(("http://", "https://")):
            return False

        return True

    def send(
        self,
        subject: str,
        message: str,
        severity: NotificationSeverity,
    ) -> NotificationResult:
        """Send notification to configured webhook URL.

        Args:
            subject: Notification title.
            message: Notification body.
            severity: Notification severity.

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
            url = self.config["url"]
            method = self.config.get("method", "POST").upper()
            headers = self.config.get("headers", {"Content-Type": "application/json"})
            timeout = self.config.get("timeout", 10)

            payload = self._build_payload(subject, message, severity)

            if method == "GET":
                response = requests.get(url, params=payload, headers=headers, timeout=timeout)
            elif method == "PUT":
                response = requests.put(url, json=payload, headers=headers, timeout=timeout)
            elif method == "PATCH":
                response = requests.patch(url, json=payload, headers=headers, timeout=timeout)
            else:
                response = requests.post(url, json=payload, headers=headers, timeout=timeout)

            if 200 <= response.status_code < 300:
                return NotificationResult(
                    success=True,
                    notifier_name=self.name,
                    message=f"Webhook returned status {response.status_code}",
                )
            else:
                return NotificationResult(
                    success=False,
                    notifier_name=self.name,
                    message=f"Webhook returned status {response.status_code}",
                    error=response.text[:500],
                )

        except requests.RequestException as e:
            return NotificationResult(
                success=False,
                notifier_name=self.name,
                message="Failed to send webhook notification",
                error=str(e),
            )
        except Exception as e:
            return NotificationResult(
                success=False,
                notifier_name=self.name,
                message="Unexpected error sending webhook notification",
                error=str(e),
            )

    def _build_payload(
        self,
        subject: str,
        message: str,
        severity: NotificationSeverity,
    ) -> Dict[str, Any]:
        """Build webhook payload.

        Uses custom template from config if provided, otherwise uses default format.
        Template can use placeholders: {{subject}}, {{message}}, {{severity}}, {{timestamp}}
        """
        import datetime

        template = self.config.get("template")

        if template and isinstance(template, dict):
            return self._apply_template(
                template,
                subject=subject,
                message=message,
                severity=severity.value,
                timestamp=datetime.datetime.now().isoformat(),
            )

        return {
            "subject": subject,
            "message": message,
            "severity": severity.value,
            "timestamp": datetime.datetime.now().isoformat(),
            "source": "cert-watch",
        }

    def _apply_template(self, template: Any, **kwargs: str) -> Any:
        """Recursively apply template substitutions."""
        if isinstance(template, str):
            result = template
            for key, value in kwargs.items():
                result = result.replace(f"{{{{{key}}}}}", value)
            return result
        elif isinstance(template, dict):
            return {k: self._apply_template(v, **kwargs) for k, v in template.items()}
        elif isinstance(template, list):
            return [self._apply_template(item, **kwargs) for item in template]
        else:
            return template
