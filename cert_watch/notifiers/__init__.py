"""Notification adapters for cert-watch."""

from .base import Notifier, NotificationResult, NotificationSeverity
from .email import EmailNotifier
from .slack import SlackNotifier
from .webhook import WebhookNotifier

__all__ = [
    "Notifier",
    "NotificationResult",
    "NotificationSeverity",
    "EmailNotifier",
    "SlackNotifier",
    "WebhookNotifier",
]

NOTIFIER_REGISTRY = {
    "email": EmailNotifier,
    "slack": SlackNotifier,
    "webhook": WebhookNotifier,
}


def get_notifier(notifier_type: str, config: dict) -> Notifier:
    """Factory function to get a notifier instance by type.

    Extension Point:
        To add a new notification channel:
        1. Create a new class in this directory that inherits from Notifier
        2. Implement the abstract methods: name(), send(), validate_config()
        3. Register it in the NOTIFIER_REGISTRY dict above

    Example for adding a new 'teams' notifier:
        ```python
        # cert_watch/notifiers/teams.py
        from .base import Notifier, NotificationResult

        class TeamsNotifier(Notifier):
            @property
            def name(self) -> str:
                return "teams"

            def validate_config(self) -> bool:
                return "webhook_url" in self.config

            def send(self, subject: str, message: str, severity: NotificationSeverity) -> NotificationResult:
                # Implementation
                pass
        ```

        Then add to NOTIFIER_REGISTRY:
        `"teams": TeamsNotifier`
    """
    notifier_class = NOTIFIER_REGISTRY.get(notifier_type.lower())
    if notifier_class is None:
        raise ValueError(f"Unknown notifier type: {notifier_type}. "
                        f"Available types: {', '.join(NOTIFIER_REGISTRY.keys())}")
    return notifier_class(config)
