"""CLI entry point for cert-watch.

Provides subcommands: check, list, history, notify-test
"""

import sys
from datetime import datetime
from typing import List, Optional

import click
from colorama import Fore, Style, init as colorama_init

from . import __version__
from .config import load_config, load_domains_from_csv, ConfigError
from .certificate import fetch_certificate, CertificateError, format_certificate_info
from .models import (
    AlertLevel,
    AppConfig,
    CertificateInfo,
    CheckResult,
    CheckSummary,
    DomainConfig,
    NotificationSeverity,
)
from .rules import (
    CheckEngine,
    build_notification_payload,
    filter_results_for_notification,
    get_notification_severity,
)
from .notifiers import get_notifier, NotificationResult as NotifierResult
from .storage import Storage, CertificateChange


colorama_init()


class Colors:
    """Terminal color shortcuts."""
    GREEN = Fore.GREEN
    YELLOW = Fore.YELLOW
    MAGENTA = Fore.MAGENTA
    RED = Fore.RED
    CYAN = Fore.CYAN
    BLUE = Fore.BLUE
    WHITE = Fore.WHITE
    BRIGHT = Style.BRIGHT
    RESET = Style.RESET_ALL
    DIM = Style.DIM

    @staticmethod
    def level(alert_level: AlertLevel) -> str:
        """Get color for an alert level."""
        mapping = {
            AlertLevel.OK: Colors.GREEN,
            AlertLevel.WARNING: Colors.YELLOW,
            AlertLevel.DANGER: Colors.MAGENTA,
            AlertLevel.CRITICAL: Colors.RED,
            AlertLevel.ERROR: Colors.RED,
            AlertLevel.EXPIRED: Colors.RED,
        }
        return mapping.get(alert_level, Colors.WHITE)


def _colorize(text: str, color: str) -> str:
    """Add color to text if output is a terminal."""
    if sys.stdout.isatty():
        return f"{color}{text}{Colors.RESET}"
    return text


def _load_app_config(
    config_path: Optional[str],
    csv_path: Optional[str],
    host: Optional[str],
) -> AppConfig:
    """Load application configuration from various sources."""
    try:
        config = load_config(config_path)
    except ConfigError as e:
        click.echo(f"{Colors.RED}Error loading config:{Colors.RESET} {e}", err=True)
        sys.exit(1)

    if csv_path:
        try:
            csv_domains = load_domains_from_csv(csv_path)
            config.domains.extend(csv_domains)
        except ConfigError as e:
            click.echo(f"{Colors.RED}Error loading CSV:{Colors.RESET} {e}", err=True)
            sys.exit(1)

    if host:
        port = 443
        if ":" in host:
            parts = host.rsplit(":", 1)
            host = parts[0]
            try:
                port = int(parts[1])
            except ValueError:
                click.echo(f"{Colors.RED}Invalid port in host:{Colors.RESET} {host}", err=True)
                sys.exit(1)
        config.domains.append(DomainConfig(host=host, port=port))

    return config


def _print_result(result: CheckResult, verbose: bool = False) -> None:
    """Print a single check result."""
    if not result.success:
        status = _colorize("FAILED", Colors.RED)
        click.echo(f"  {status} {result.domain.display_name}: {result.error}")
        return

    cert = result.certificate
    if not cert:
        return

    alert = result.alert
    if alert:
        level_color = Colors.level(alert.level)
        level_str = _colorize(alert.level.value.upper(), level_color)
        days_str = _colorize(f"{alert.days_left}d", level_color)

        if alert.level == AlertLevel.OK:
            status = _colorize("✓", Colors.GREEN)
            click.echo(f"  {status} {result.domain.display_name}: "
                      f"{days_str} left ({alert.level.value})")
        else:
            status = _colorize("⚠", level_color)
            click.echo(f"  {status} {result.domain.display_name}: "
                      f"{level_str} - {days_str} left - "
                      f"expires {cert.not_after.strftime('%Y-%m-%d')}")

    if verbose and cert:
        click.echo(f"      Subject: {cert.subject}")
        click.echo(f"      Issuer: {cert.issuer}")
        click.echo(f"      SANs: {', '.join(cert.san) if cert.san else 'None'}")
        click.echo(f"      Fingerprint: {cert.fingerprint}")
        click.echo(f"      Chain: {'complete' if cert.chain_complete else 'incomplete'}")


def _print_summary(summary: CheckSummary) -> None:
    """Print check summary."""
    click.echo("")
    click.echo(_colorize("=" * 60, Colors.DIM))
    click.echo(_colorize("SUMMARY", Colors.BRIGHT + Colors.CYAN))
    click.echo(_colorize("=" * 60, Colors.DIM))

    total = _colorize(str(summary.total), Colors.BRIGHT)
    success = _colorize(str(summary.success), Colors.GREEN)
    failed = _colorize(str(summary.failed), Colors.RED) if summary.failed > 0 else str(summary.failed)

    click.echo(f"  Total domains: {total}")
    click.echo(f"  Success: {success}, Failed: {failed}")

    if summary.expired > 0:
        click.echo(f"  {_colorize('EXPIRED', Colors.RED)}: {summary.expired}")
    if summary.critical > 0:
        click.echo(f"  {_colorize('Critical (<=7d)', Colors.RED)}: {summary.critical}")
    if summary.danger > 0:
        click.echo(f"  {_colorize('Danger (<=14d)', Colors.MAGENTA)}: {summary.danger}")
    if summary.warning > 0:
        click.echo(f"  {_colorize('Warning (<=30d)', Colors.YELLOW)}: {summary.warning}")
    click.echo(f"  {_colorize('OK', Colors.GREEN)}: {summary.ok}")

    if summary.completed_at and summary.started_at:
        duration = summary.completed_at - summary.started_at
        click.echo(f"\n  Duration: {duration.total_seconds():.1f}s")

    click.echo(f"  Exit code: {summary.exit_code}")
    click.echo(_colorize("=" * 60, Colors.DIM))


def _send_notifications(
    config: AppConfig,
    results: List[CheckResult],
    summary: CheckSummary,
    dry_run: bool = False,
) -> List[NotifierResult]:
    """Send notifications through configured channels."""
    notification_results: List[NotifierResult] = []

    if not config.notifiers:
        return notification_results

    click.echo("\n" + _colorize("Sending notifications...", Colors.CYAN))

    subject, message = build_notification_payload(results, summary)

    for notifier_config in config.notifiers:
        if not notifier_config.enabled:
            click.echo(f"  {_colorize('SKIP', Colors.DIM)} {notifier_config.name}: disabled")
            continue

        if notifier_config.is_silenced():
            until = notifier_config.silence_until.strftime('%Y-%m-%d %H:%M')
            click.echo(f"  {_colorize('SILENCED', Colors.YELLOW)} {notifier_config.name}: until {until}")
            continue

        filtered_results = filter_results_for_notification(results, notifier_config.min_severity)

        relevant_results = [
            r for r in filtered_results
            if notifier_config.should_notify(r)
        ]

        if not relevant_results:
            click.echo(f"  {_colorize('SKIP', Colors.DIM)} {notifier_config.name}: no relevant alerts")
            continue

        max_severity = NotificationSeverity.INFO
        for r in relevant_results:
            if r.alert:
                sev = get_notification_severity(r.alert.level)
                if sev.value > max_severity.value:
                    max_severity = sev

        try:
            notifier = get_notifier(notifier_config.type, notifier_config.config)
            notifier_name = f"{notifier_config.name} ({notifier.name})"

            if dry_run:
                click.echo(f"  {_colorize('DRY-RUN', Colors.BLUE)} {notifier_name}: would send notification")
                notification_results.append(NotifierResult(
                    success=True,
                    notifier_name=notifier_name,
                    message="Dry run - notification not sent",
                ))
                continue

            result = notifier.send(subject, message, max_severity)
            notification_results.append(result)

            if result.success:
                status = _colorize("✓", Colors.GREEN)
                click.echo(f"  {status} {notifier_name}: {result.message}")
            else:
                status = _colorize("✗", Colors.RED)
                click.echo(f"  {status} {notifier_name}: {result.message}")
                if result.error:
                    click.echo(f"      Error: {result.error}")

        except Exception as e:
            click.echo(f"  {_colorize('ERROR', Colors.RED)} {notifier_config.name}: {e}")
            notification_results.append(NotifierResult(
                success=False,
                notifier_name=notifier_config.name,
                message="Failed to initialize notifier",
                error=str(e),
            ))

    return notification_results


def _print_changes(changes: List[CertificateChange]) -> None:
    """Print detected certificate changes."""
    if not changes:
        return

    click.echo("\n" + _colorize("Certificate changes detected:", Colors.CYAN))
    for change in changes:
        click.echo(f"  {_colorize(change.domain, Colors.BRIGHT)}")
        click.echo(f"    Old issuer: {change.old_issuer}")
        click.echo(f"    New issuer: {change.new_issuer}")
        click.echo(f"    Old expiry: {change.old_not_after.strftime('%Y-%m-%d')}")
        click.echo(f"    New expiry: {change.new_not_after.strftime('%Y-%m-%d')}")
        extended = (change.new_not_after - change.old_not_after).days
        if extended > 0:
            click.echo(f"    Extended by: {_colorize(f'+{extended} days', Colors.GREEN)}")
        click.echo(f"    Old fingerprint: {change.old_fingerprint[:32]}...")
        click.echo(f"    New fingerprint: {change.new_fingerprint[:32]}...")


@click.group()
@click.version_option(version=__version__)
@click.option("--config", "-c", type=click.Path(exists=False, dir_okay=False),
              help="Path to configuration file")
@click.pass_context
def cli(ctx: click.Context, config: Optional[str]) -> None:
    """cert-watch - SSL/TLS certificate expiration monitoring CLI tool."""
    ctx.ensure_object(dict)
    ctx.obj["config_path"] = config


@cli.command()
@click.option("--csv", "-f", type=click.Path(exists=True, dir_okay=False),
              help="Path to CSV file with domains")
@click.option("--host", "-h", help="Single host to check (host:port)")
@click.option("--group", "-g", help="Only check domains in this group")
@click.option("--concurrency", "-j", type=int, help="Concurrent check count")
@click.option("--timeout", "-t", type=int, help="Connection timeout in seconds")
@click.option("--notify/--no-notify", default=True, help="Enable/disable notifications")
@click.option("--dry-run", is_flag=True, help="Don't actually send notifications")
@click.option("--no-save", is_flag=True, help="Don't save results to database")
@click.option("--verbose", "-v", is_flag=True, help="Verbose output")
@click.pass_context
def check(
    ctx: click.Context,
    csv: Optional[str],
    host: Optional[str],
    group: Optional[str],
    concurrency: Optional[int],
    timeout: Optional[int],
    notify: bool,
    dry_run: bool,
    no_save: bool,
    verbose: bool,
) -> None:
    """Check certificates for all configured domains."""
    config_path = ctx.obj.get("config_path")
    config = _load_app_config(config_path, csv, host)

    if concurrency:
        config.concurrency = concurrency
    if timeout:
        config.timeout = timeout

    if group:
        config.domains = [d for d in config.domains if d.group == group]

    if not config.domains:
        click.echo(f"{Colors.RED}No domains to check.{Colors.RESET}")
        click.echo("Configure domains via config file, --csv, or --host.")
        sys.exit(1)

    click.echo(_colorize(f"Checking {len(config.domains)} domain(s)...", Colors.CYAN))

    def progress_callback(completed: int, total: int, result: CheckResult) -> None:
        click.echo(f"  [{completed}/{total}] {result.domain.display_name}")
        _print_result(result, verbose)

    engine = CheckEngine(config, progress_callback=progress_callback)
    results, summary = engine.check_all()

    _print_summary(summary)

    if not no_save:
        try:
            storage = Storage(config.db_path)
            run_id = storage.save_check_run(results, summary)
            click.echo(f"\nSaved to database (run #{run_id})")

            changes = storage.detect_changes(results)
            _print_changes(changes)
        except Exception as e:
            click.echo(f"{Colors.YELLOW}Warning: Failed to save results:{Colors.RESET} {e}")

    if notify and not dry_run:
        _send_notifications(config, results, summary, dry_run=dry_run)
    elif notify and dry_run:
        _send_notifications(config, results, summary, dry_run=True)

    sys.exit(summary.exit_code)


@cli.command("list")
@click.option("--csv", "-f", type=click.Path(exists=True, dir_okay=False),
              help="Path to CSV file with domains")
@click.option("--host", "-h", help="Single host to check (host:port)")
@click.option("--group", "-g", help="Only list domains in this group")
@click.option("--tag", "-t", help="Only list domains with this tag")
@click.pass_context
def list_domains(
    ctx: click.Context,
    csv: Optional[str],
    host: Optional[str],
    group: Optional[str],
    tag: Optional[str],
) -> None:
    """List configured domains without checking."""
    config_path = ctx.obj.get("config_path")
    config = _load_app_config(config_path, csv, host)

    if group:
        config.domains = [d for d in config.domains if d.group == group]
    if tag:
        config.domains = [d for d in config.domains if tag in d.tags]

    if not config.domains:
        click.echo("No domains configured.")
        return

    click.echo(_colorize(f"Configured domains ({len(config.domains)}):", Colors.CYAN))

    groups: dict = {}
    for domain in config.domains:
        if domain.group not in groups:
            groups[domain.group] = []
        groups[domain.group].append(domain)

    for group_name, domains in groups.items():
        click.echo(f"\n  {_colorize(f'[{group_name}]', Colors.BRIGHT + Colors.CYAN)}")
        for d in domains:
            tags = f" [{', '.join(d.tags)}]" if d.tags else ""
            click.echo(f"    {d.display_name}{tags}")

    if config.thresholds:
        t = config.thresholds
        click.echo(f"\n{_colorize('Thresholds:', Colors.DIM)}")
        click.echo(f"  Warning: {t.warning} days")
        click.echo(f"  Danger: {t.danger} days")
        click.echo(f"  Critical: {t.critical} days")


@cli.command()
@click.option("--domain", "-d", help="Show history for specific domain")
@click.option("--limit", "-n", type=int, default=10, help="Number of records to show")
@click.option("--runs", is_flag=True, help="Show recent check runs")
@click.option("--run-id", type=int, help="Show details for specific run")
@click.option("--trend", is_flag=True, help="Show expiration trend for a domain")
@click.option("--expiring", is_flag=True, help="Show currently expiring certificates")
@click.pass_context
def history(
    ctx: click.Context,
    domain: Optional[str],
    limit: int,
    runs: bool,
    run_id: Optional[int],
    trend: bool,
    expiring: bool,
) -> None:
    """View check history and trends."""
    config_path = ctx.obj.get("config_path")
    config = _load_app_config(config_path, None, None)

    try:
        storage = Storage(config.db_path)
    except Exception as e:
        click.echo(f"{Colors.RED}Error opening database:{Colors.RESET} {e}", err=True)
        sys.exit(1)

    if run_id:
        records = storage.get_run_results(run_id)
        if not records:
            click.echo(f"No results found for run #{run_id}")
            return
        click.echo(_colorize(f"Check run #{run_id} results:", Colors.CYAN))
        for rec in records:
            level_color = Colors.level(AlertLevel(rec.alert_level)) if rec.alert_level else Colors.WHITE
            level_str = _colorize(rec.alert_level.upper(), level_color) if rec.alert_level else "UNKNOWN"
            days_str = _colorize(f"{rec.days_left}d", level_color) if rec.days_left >= 0 else _colorize("expired", Colors.RED)
            click.echo(f"  {level_str} {rec.domain}:{rec.port} - {days_str}")
        return

    if trend:
        if not domain:
            click.echo(f"{Colors.RED}--domain is required for --trend{Colors.RESET}", err=True)
            sys.exit(1)
        trend_data = storage.get_trend(domain, days=90)
        if not trend_data.dates:
            click.echo(f"No history found for {domain}")
            return
        click.echo(_colorize(f"Expiration trend for {domain} (last 90 days):", Colors.CYAN))
        click.echo("  Date          Days Left  Level")
        click.echo("  " + _colorize("-" * 45, Colors.DIM))
        for date, days, level in zip(trend_data.dates, trend_data.days_left, trend_data.alert_levels):
            level_color = Colors.level(AlertLevel(level)) if level else Colors.WHITE
            days_str = _colorize(f"{days:>7}d", level_color)
            level_str = _colorize(level.upper(), level_color)
            click.echo(f"  {date.strftime('%Y-%m-%d')}   {days_str}     {level_str}")
        return

    if expiring:
        records = storage.get_expiring_domains(limit=limit)
        if not records:
            click.echo("No expiring certificates found. All good! 🎉")
            return
        click.echo(_colorize(f"Expiring certificates (from latest check):", Colors.CYAN))
        click.echo("  Domain               Days Left  Expires      Level")
        click.echo("  " + _colorize("-" * 60, Colors.DIM))
        for rec in records:
            level_color = Colors.level(AlertLevel(rec.alert_level))
            days_str = _colorize(f"{rec.days_left:>7}d", level_color)
            level_str = _colorize(rec.alert_level.upper(), level_color)
            expiry = rec.not_after.strftime('%Y-%m-%d')
            click.echo(f"  {rec.domain:<20} {days_str}     {expiry}  {level_str}")
        return

    if runs:
        recent_runs = storage.get_recent_runs(limit)
        if not recent_runs:
            click.echo("No check runs found.")
            return
        click.echo(_colorize(f"Recent check runs:", Colors.CYAN))
        click.echo("  ID   Date                 Total  OK    Warn  Fail  Exit")
        click.echo("  " + _colorize("-" * 65, Colors.DIM))
        for run in recent_runs:
            exit_color = Colors.GREEN if run.exit_code == 0 else Colors.RED
            exit_str = _colorize(f"{run.exit_code:>3}", exit_color)
            date_str = run.completed_at.strftime('%Y-%m-%d %H:%M')
            click.echo(f"  {run.id:<4} {date_str:<20} {run.total_domains:<5}  "
                      f"{run.ok_count:<4}  {run.warning_count + run.danger_count + run.critical_count + run.expired_count:<4}  "
                      f"{run.failed_count:<4}  {exit_str}")
        return

    if domain:
        records = storage.get_domain_history(domain, limit)
        if not records:
            click.echo(f"No history found for {domain}")
            return
        click.echo(_colorize(f"History for {domain}:", Colors.CYAN))
        click.echo("  Date                 Days Left  Level")
        click.echo("  " + _colorize("-" * 45, Colors.DIM))
        for rec in records:
            level_color = Colors.level(AlertLevel(rec.alert_level)) if rec.alert_level else Colors.WHITE
            days_str = _colorize(f"{rec.days_left:>7}d", level_color)
            level_str = _colorize(rec.alert_level.upper(), level_color) if rec.alert_level else "UNKNOWN"
            date_str = rec.checked_at.strftime('%Y-%m-%d %H:%M')
            click.echo(f"  {date_str:<20} {days_str}     {level_str}")
        return

    click.echo("Use one of: --domain, --runs, --run-id, --trend, --expiring")


@cli.command("notify-test")
@click.option("--notifier", "-n", help="Test specific notifier by name")
@click.option("--list", "-l", is_flag=True, help="List configured notifiers")
@click.pass_context
def notify_test(ctx: click.Context, notifier: Optional[str], list: bool) -> None:
    """Test notification channels."""
    config_path = ctx.obj.get("config_path")
    config = _load_app_config(config_path, None, None)

    if list:
        if not config.notifiers:
            click.echo("No notifiers configured.")
            return
        click.echo(_colorize("Configured notifiers:", Colors.CYAN))
        for nc in config.notifiers:
            status = _colorize("enabled", Colors.GREEN) if nc.enabled else _colorize("disabled", Colors.RED)
            click.echo(f"  {nc.name} ({nc.type}) - {status}")
            if nc.silence_until:
                until = nc.silence_until.strftime('%Y-%m-%d %H:%M')
                click.echo(f"    Silenced until: {until}")
            if nc.min_severity:
                click.echo(f"    Min severity: {nc.min_severity.value}")
        return

    notifiers_to_test = config.notifiers
    if notifier:
        notifiers_to_test = [n for n in config.notifiers if n.name == notifier]
        if not notifiers_to_test:
            click.echo(f"{Colors.RED}Notifier '{notifier}' not found{Colors.RESET}", err=True)
            sys.exit(1)

    if not notifiers_to_test:
        click.echo(f"{Colors.RED}No notifiers configured{Colors.RESET}", err=True)
        sys.exit(1)

    click.echo(_colorize("Testing notification channels...", Colors.CYAN))

    all_success = True
    for nc in notifiers_to_test:
        try:
            notifier_instance = get_notifier(nc.type, nc.config)
            notifier_name = f"{nc.name} ({notifier_instance.name})"

            if not nc.enabled:
                click.echo(f"  {_colorize('SKIP', Colors.DIM)} {notifier_name}: disabled")
                continue

            if not notifier_instance.validate_config():
                click.echo(f"  {_colorize('FAIL', Colors.RED)} {notifier_name}: invalid configuration")
                all_success = False
                continue

            result = notifier_instance.test()
            if result.success:
                click.echo(f"  {_colorize('✓', Colors.GREEN)} {notifier_name}: {result.message}")
            else:
                click.echo(f"  {_colorize('✗', Colors.RED)} {notifier_name}: {result.message}")
                if result.error:
                    click.echo(f"      Error: {result.error}")
                all_success = False

        except Exception as e:
            click.echo(f"  {_colorize('ERROR', Colors.RED)} {nc.name}: {e}")
            all_success = False

    sys.exit(0 if all_success else 1)


@cli.command()
@click.argument("host")
@click.option("--port", "-p", type=int, default=443, help="Port number")
@click.option("--timeout", "-t", type=int, default=10, help="Connection timeout")
def show(host: str, port: int, timeout: int) -> None:
    """Show full certificate details for a single host."""
    domain = DomainConfig(host=host, port=port)

    try:
        with click.progressbar(length=1, label="Connecting...") as bar:
            cert = fetch_certificate(domain, timeout=timeout)
            bar.update(1)
    except CertificateError as e:
        click.echo(f"{Colors.RED}Error:{Colors.RESET} {e}", err=True)
        sys.exit(1)

    click.echo("")
    click.echo(_colorize("Certificate Details", Colors.BRIGHT + Colors.CYAN))
    click.echo(_colorize("=" * 60, Colors.DIM))
    click.echo(format_certificate_info(cert))


def main() -> None:
    """Main entry point for the CLI."""
    try:
        cli(obj={})
    except KeyboardInterrupt:
        click.echo("\nInterrupted by user")
        sys.exit(130)


if __name__ == "__main__":
    main()
