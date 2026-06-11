"""Configuration loader for cert-watch.

Supports loading from YAML config files and CSV domain lists.
"""

import csv
import os
from datetime import datetime
from typing import List, Optional, Dict, Any

import yaml

from .models import (
    AppConfig,
    DomainConfig,
    AlertThresholds,
    NotifierConfig,
    NotificationSeverity,
)


class ConfigError(Exception):
    """Raised when configuration is invalid."""
    pass


def load_config(config_path: Optional[str] = None) -> AppConfig:
    """Load configuration from a YAML file.

    Args:
        config_path: Path to the YAML configuration file.
                    If None, looks in default locations.

    Returns:
        AppConfig object with loaded configuration.

    Raises:
        ConfigError: If configuration is invalid or cannot be loaded.
    """
    if config_path is None:
        config_path = _find_default_config()

    if config_path is None or not os.path.exists(config_path):
        return AppConfig(config_path=config_path)

    try:
        with open(config_path, "r", encoding="utf-8") as f:
            raw_config = yaml.safe_load(f) or {}
    except yaml.YAMLError as e:
        raise ConfigError(f"Invalid YAML in config file {config_path}: {e}")
    except IOError as e:
        raise ConfigError(f"Cannot read config file {config_path}: {e}")

    return _parse_config(raw_config, config_path)


def load_domains_from_csv(csv_path: str) -> List[DomainConfig]:
    """Load domain list from a CSV file.

    CSV format:
        host,port,group,tags
        example.com,443,production,web,api
        test.com,8443,testing,internal

    Args:
        csv_path: Path to the CSV file.

    Returns:
        List of DomainConfig objects.

    Raises:
        ConfigError: If CSV file cannot be loaded or is invalid.
    """
    if not os.path.exists(csv_path):
        raise ConfigError(f"CSV file not found: {csv_path}")

    domains: List[DomainConfig] = []

    try:
        with open(csv_path, "r", encoding="utf-8") as f:
            reader = csv.DictReader(f)

            if reader.fieldnames is None or "host" not in reader.fieldnames:
                raise ConfigError("CSV must have 'host' column")

            for row_num, row in enumerate(reader, start=2):
                try:
                    domain = _parse_csv_row(row, row_num)
                    domains.append(domain)
                except (ValueError, KeyError) as e:
                    raise ConfigError(f"Error in CSV row {row_num}: {e}")
    except IOError as e:
        raise ConfigError(f"Cannot read CSV file {csv_path}: {e}")

    return domains


def _find_default_config() -> Optional[str]:
    """Search for config file in default locations."""
    candidates = [
        "./cert-watch.yaml",
        "./cert-watch.yml",
        "./config.yaml",
        "./config.yml",
        "~/.cert-watch/config.yaml",
        "~/.cert-watch/config.yml",
        "/etc/cert-watch/config.yaml",
        "/etc/cert-watch/config.yml",
    ]

    for candidate in candidates:
        expanded = os.path.expanduser(candidate)
        if os.path.exists(expanded):
            return expanded

    return None


def _parse_config(raw_config: Dict[str, Any], config_path: str) -> AppConfig:
    """Parse raw YAML config into AppConfig object."""
    config = AppConfig(config_path=config_path)

    if "thresholds" in raw_config:
        config.thresholds = _parse_thresholds(raw_config["thresholds"])

    if "concurrency" in raw_config:
        concurrency = raw_config["concurrency"]
        if not isinstance(concurrency, int) or concurrency < 1:
            raise ConfigError("concurrency must be a positive integer")
        config.concurrency = concurrency

    if "timeout" in raw_config:
        timeout = raw_config["timeout"]
        if not isinstance(timeout, int) or timeout < 1:
            raise ConfigError("timeout must be a positive integer")
        config.timeout = timeout

    if "db_path" in raw_config:
        config.db_path = str(raw_config["db_path"])

    if "domains" in raw_config:
        config.domains = _parse_domains(raw_config["domains"])

    if "domain_files" in raw_config:
        for file_config in raw_config["domain_files"]:
            if isinstance(file_config, str):
                csv_path = file_config
            elif isinstance(file_config, dict):
                csv_path = file_config.get("path", "")
            else:
                raise ConfigError("Invalid domain_files entry")

            csv_domains = load_domains_from_csv(csv_path)

            if isinstance(file_config, dict):
                group = file_config.get("group")
                tags = file_config.get("tags", [])
                for domain in csv_domains:
                    if group and domain.group == "default":
                        domain.group = group
                    if tags:
                        domain.tags.extend(tags)

            config.domains.extend(csv_domains)

    if "notifiers" in raw_config:
        config.notifiers = _parse_notifiers(raw_config["notifiers"])

    return config


def _parse_thresholds(raw_thresholds: Dict[str, Any]) -> AlertThresholds:
    """Parse alert thresholds from config."""
    if not isinstance(raw_thresholds, dict):
        raise ConfigError("thresholds must be a dictionary")

    kwargs = {}
    for key in ["critical", "danger", "warning"]:
        if key in raw_thresholds:
            value = raw_thresholds[key]
            if not isinstance(value, int) or value < 1:
                raise ConfigError(f"thresholds.{key} must be a positive integer")
            kwargs[key] = value

    return AlertThresholds(**kwargs)


def _parse_domains(raw_domains: Any) -> List[DomainConfig]:
    """Parse domain list from config."""
    if not isinstance(raw_domains, list):
        raise ConfigError("domains must be a list")

    domains: List[DomainConfig] = []

    for i, raw_domain in enumerate(raw_domains):
        if isinstance(raw_domain, str):
            domains.append(_parse_domain_string(raw_domain))
        elif isinstance(raw_domain, dict):
            domains.append(_parse_domain_dict(raw_domain, i))
        else:
            raise ConfigError(f"Invalid domain entry at index {i}")

    return domains


def _parse_domain_string(host_str: str) -> DomainConfig:
    """Parse a simple host string (host:port) into DomainConfig."""
    if ":" in host_str:
        parts = host_str.rsplit(":", 1)
        host = parts[0]
        try:
            port = int(parts[1])
        except ValueError:
            raise ConfigError(f"Invalid port in domain: {host_str}")
    else:
        host = host_str
        port = 443

    return DomainConfig(host=host, port=port)


def _parse_domain_dict(raw_domain: Dict[str, Any], index: int) -> DomainConfig:
    """Parse a dictionary domain entry into DomainConfig."""
    if "host" not in raw_domain:
        raise ConfigError(f"Domain at index {index} missing 'host' field")

    host = raw_domain["host"]
    port = int(raw_domain.get("port", 443))
    group = raw_domain.get("group", "default")
    tags = raw_domain.get("tags", [])
    thresholds = raw_domain.get("thresholds")

    if not isinstance(tags, list):
        raise ConfigError(f"Domain {host} 'tags' must be a list")

    if thresholds is not None and not isinstance(thresholds, dict):
        raise ConfigError(f"Domain {host} 'thresholds' must be a dictionary")

    return DomainConfig(
        host=host,
        port=port,
        group=group,
        tags=tags,
        thresholds=thresholds,
    )


def _parse_csv_row(row: Dict[str, str], row_num: int) -> DomainConfig:
    """Parse a single CSV row into DomainConfig."""
    host = row.get("host", "").strip()
    if not host:
        raise ValueError(f"Missing host in row {row_num}")

    port_str = row.get("port", "443").strip()
    try:
        port = int(port_str) if port_str else 443
    except ValueError:
        raise ValueError(f"Invalid port '{port_str}' for host {host}")

    group = row.get("group", "default").strip() or "default"

    tags_str = row.get("tags", "").strip()
    tags = [t.strip() for t in tags_str.split(",") if t.strip()] if tags_str else []

    return DomainConfig(
        host=host,
        port=port,
        group=group,
        tags=tags,
    )


def _parse_notifiers(raw_notifiers: Any) -> List[NotifierConfig]:
    """Parse notifier configurations from config."""
    if not isinstance(raw_notifiers, list):
        raise ConfigError("notifiers must be a list")

    notifiers: List[NotifierConfig] = []

    for i, raw_notifier in enumerate(raw_notifiers):
        if not isinstance(raw_notifier, dict):
            raise ConfigError(f"Notifier at index {i} must be a dictionary")

        notifier = _parse_notifier_dict(raw_notifier, i)
        notifiers.append(notifier)

    return notifiers


def _parse_notifier_dict(raw: Dict[str, Any], index: int) -> NotifierConfig:
    """Parse a single notifier configuration."""
    if "type" not in raw:
        raise ConfigError(f"Notifier at index {index} missing 'type' field")

    notifier_type = raw["type"]
    name = raw.get("name", f"{notifier_type}_{index}")
    enabled = raw.get("enabled", True)
    config = raw.get("config", {})

    min_severity_str = raw.get("min_severity", "warning").lower()
    try:
        min_severity = NotificationSeverity(min_severity_str)
    except ValueError:
        raise ConfigError(
            f"Invalid min_severity '{min_severity_str}' for notifier {name}. "
            f"Valid values: {[s.value for s in NotificationSeverity]}"
        )

    silence_until = None
    if "silence_until" in raw:
        try:
            silence_until = datetime.fromisoformat(raw["silence_until"])
        except (ValueError, TypeError):
            raise ConfigError(f"Invalid silence_until for notifier {name}. Use ISO 8601 format.")

    domains = raw.get("domains", [])
    groups = raw.get("groups", [])
    tags = raw.get("tags", [])

    if not isinstance(domains, list):
        raise ConfigError(f"Notifier {name} 'domains' must be a list")
    if not isinstance(groups, list):
        raise ConfigError(f"Notifier {name} 'groups' must be a list")
    if not isinstance(tags, list):
        raise ConfigError(f"Notifier {name} 'tags' must be a list")

    return NotifierConfig(
        type=notifier_type,
        name=name,
        enabled=enabled,
        config=config,
        min_severity=min_severity,
        silence_until=silence_until,
        domains=domains,
        groups=groups,
        tags=tags,
    )
