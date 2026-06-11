"""Base class for notification adapters.

Extension Point:
    To add a new notification channel:
    1. Create a new file in this directory (e.g., teams.py)
    2. Inherit from the Notifier abstract base class
    3. Implement the required abstract methods:
       - name: property returning the notifier type name
       - validate_config(): method to validate configuration
       - send(): method to send the notification
    4. Register the new notifier in NOTIFIER_REGISTRY in __init__.py

    Example skeleton:
        class NewNotifier(Notifier):
            @property
            def name(self) -> str:
                return "new"

            def validate_config(self) -> bool:
                # Validate required config keys
                return "required_key" in self.config

            def send(self, subject: str, message: str,
                     severity: NotificationSeverity) -> NotificationResult:
                # Implement notification logic
                pass
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, Optional


class NotificationSeverity(Enum):
    """Severity levels for notifications."""
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"
    CRITICAL = "critical"


@dataclass
class NotificationResult:
    """Result of a notification attempt."""
    success: bool
    notifier_name: str
    message: str = ""
    error: Optional[str] = None


class Notifier(ABC):
    """Abstract base class for all notification adapters.

    All notification channels must implement this interface.
    This ensures a consistent API across all notification types.

    Attributes:
        config: Dictionary containing notifier-specific configuration.
    """

    def __init__(self, config: Dict[str, Any]):
        """Initialize the notifier with configuration.

        Args:
            config: Notifier-specific configuration dictionary.
        """
        self.config = config

    @property
    @abstractmethod
    def name(self) -> str:
        """Return the name/type identifier of this notifier.

        Returns:
            String identifier (e.g., "email", "slack", "webhook").
        """
        pass

    @abstractmethod
    def validate_config(self) -> bool:
        """Validate that the configuration has all required fields.

        Returns:
            True if configuration is valid, False otherwise.
        """
        pass

    @abstractmethod
    def send(
        self,
        subject: str,
        message: str,
        severity: NotificationSeverity,
    ) -> NotificationResult:
        """Send a notification.

        Args:
            subject: Subject/title of the notification.
            message: Body/message content.
            severity: Severity level of the notification.

        Returns:
            NotificationResult indicating success or failure.
        """
        pass

    def test(self) -> NotificationResult:
        """Send a test notification.

        Default implementation sends a test message through send().
        Override if special test handling is needed.

        Returns:
            NotificationResult of the test.
        """
        if not self.validate_config():
            return NotificationResult(
                success=False,
                notifier_name=self.name,
                message="Configuration validation failed",
                error="Missing or invalid configuration",
            )

        return self.send(
            subject=f"Test notification from cert-watch",
            message=(
                f"This is a test notification from cert-watch.\n\n"
                f"Notifier type: {self.name}\n"
                f"Configuration is valid.\n\n"
                f"If you received this, your notification channel is working correctly!"
            ),
            severity=NotificationSeverity.INFO,
        )
