import asyncio
import logging
import sys
from pathlib import Path
from typing import Any, Dict, Optional

import typer
from rich.console import Console
from rich.live import Live
from rich.table import Table

from deceptenv import __version__
from deceptenv.canary.deployer import (
    clean_all_canaries,
    deploy_all_canaries,
    discover_canary_paths,
)
from deceptenv.canary.registry import CanaryRegistry
from deceptenv.config import load_config
from deceptenv.engine.forensics import ForensicsExtractor
from deceptenv.engine.mitigator import ThreatMitigator
from deceptenv.engine.monitor import CanaryMonitor
from deceptenv.engine.notifier import SlackNotifier
from deceptenv.exceptions import CanaryRegistryCorruption, OSPrimitiveError
from deceptenv.platform.proxy_config import (
    NetworkSecurityPermissions,
    SystemProxyManager,
    find_supported_browsers,
    launch_protected_browser,
)

app = typer.Typer(help="DeceptEnv: Zero-Privilege Active Deception & Defense Engine")
console = Console()


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"DeceptEnv v{__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Optional[bool] = typer.Option(
        None,
        "--version",
        "-V",
        callback=_version_callback,
        is_eager=True,
        help="Show the DeceptEnv version and exit.",
    ),
) -> None:
    """DeceptEnv CLI entrypoint."""


@app.command()
def init() -> None:
    """Deploy canary files across target paths."""
    config = load_config()
    registry = CanaryRegistry()

    console.print("[bold blue]Deploying synthetic canaries...[/bold blue]")
    try:
        deployed = deploy_all_canaries(config.canary_directory, registry=registry)
        for label, path in deployed:
            console.print(f"[green]✔[/green] Deployed {label} at {path}")
    except Exception as e:
        console.print(f"[bold red]Failed to deploy canaries: {e}[/bold red]")
        raise typer.Exit(code=1) from e


@app.command()
def list_canaries() -> None:
    """Display all active tripwires and their status."""
    config = load_config()

    table = Table(title="Active DeceptEnv Canaries")
    table.add_column("Path", style="cyan")
    table.add_column("Status", style="green")

    for path in discover_canary_paths(config.canary_directory):
        table.add_row(str(path), "Active")

    console.print(table)


@app.command()
def clean() -> None:
    """Safely unlink all synthetic .honey files and restore any backed-up OS proxy."""
    config = load_config()
    count = clean_all_canaries(config.canary_directory)
    proxy_backup = config.canary_directory / ".deceptenv_sys_proxy.json"
    if proxy_backup.exists() and not proxy_backup.is_symlink():
        SystemProxyManager(proxy_backup).disconnect(allow_gui_prompt=False)
    console.print(f"[green]Successfully cleaned {count} canaries.[/green]")


async def async_run() -> None:
    config = load_config()
    logging.basicConfig(
        level=getattr(logging, config.log_threshold, logging.WARNING),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    registry = CanaryRegistry()

    for path in discover_canary_paths(config.canary_directory):
        try:
            registry.register(path)
        except (CanaryRegistryCorruption, OSError):
            continue

    forensics = ForensicsExtractor(config)
    mitigator = ThreatMitigator(forensics)
    monitor = CanaryMonitor(
        config.canary_directory, registry, include_platform_targets=True
    )
    notifier = SlackNotifier(config)

    state: Dict[str, Any] = {
        "events": 0,
        "threats": 0,
        "last_threat": "None",
    }

    async def mitigation_callback(pid: int, path: Path) -> None:
        state["events"] += 1
        console.print(
            f"\n[bold red]ALERT: Tripwire {path} triggered by PID {pid}![/bold red]"
        )
        try:
            report = await mitigator.freeze_threat(pid)
        except OSPrimitiveError as e:
            console.print(f"[bold red]Mitigation error for PID {pid}: {e}[/bold red]")
            return

        if report:
            state["threats"] += 1
            state["last_threat"] = f"PID {pid}"
            console.print(
                f"[green]Successfully neutralized PID {pid}. Forensic snapshot saved.[/green]"
            )
            console.print(report.model_dump_json(indent=2))

            try:
                await notifier.notify_incident(report, pid, path)
            except Exception as e:
                logging.getLogger(__name__).warning(f"Slack alert dispatch failed: {e}")

    def generate_table() -> Table:
        table = Table(title="DeceptEnv Live Telemetry")
        table.add_column("Metric", style="cyan")
        table.add_column("Value", style="magenta")
        table.add_row("Active Tripwires", str(len(registry.get_all_paths())))
        table.add_row("Events Processed", str(state["events"]))
        table.add_row("Threats Neutralized", str(state["threats"]))
        table.add_row("Last Threat", state["last_threat"])
        return table

    async def render_ui() -> None:
        with Live(generate_table(), refresh_per_second=4) as live:
            while True:
                await asyncio.sleep(0.5)
                live.update(generate_table())

    ui_task = asyncio.create_task(render_ui())
    monitor_task = asyncio.create_task(monitor.start(mitigation_callback))

    try:
        await asyncio.gather(ui_task, monitor_task)
    except asyncio.CancelledError:
        pass
    finally:
        ui_task.cancel()
        monitor_task.cancel()
        await asyncio.gather(ui_task, monitor_task, return_exceptions=True)


@app.command()
def run() -> None:
    """Start the active deception monitor in the foreground."""
    try:
        asyncio.run(async_run())
    except KeyboardInterrupt:
        console.print("[yellow]Shutting down DeceptEnv.[/yellow]")


@app.command()
def dashboard(
    port: int = typer.Option(
        8080, "--port", "-p", min=1, max=65535, help="Web dashboard loopback port."
    ),
    proxy_port: int = typer.Option(
        8888,
        "--proxy-port",
        min=0,
        max=65535,
        help="Filter proxy loopback port (0 for ephemeral).",
    ),
    system_proxy: bool = typer.Option(
        False,
        "--system-proxy",
        help="Connect OS system proxy on startup (automatically restored on exit).",
    ),
) -> None:
    """Launch the real-time visual web dashboard at http://localhost:PORT."""
    from deceptenv.web import start_server

    console.print(
        f"[bold green]Starting DeceptEnv Web Dashboard on http://localhost:{port}[/bold green]"
    )
    start_server(port=port, proxy_port=proxy_port, connect_system_proxy=system_proxy)


@app.command(name="connect-proxy")
def connect_proxy(
    port: int = typer.Option(
        8888, "--port", "-p", min=1, max=65535, help="Local filter proxy port."
    ),
    no_gui: bool = typer.Option(
        False, "--no-gui", help="Do not display OS Touch ID/password elevation prompt."
    ),
    yes: bool = typer.Option(
        False,
        "--yes",
        "-y",
        help="Skip first-run network & security permission confirmation prompt.",
    ),
) -> None:
    """Route OS-wide HTTP/HTTPS traffic through DeceptEnv's real-time blocker proxy."""
    config = load_config()
    perms = NetworkSecurityPermissions(
        config.canary_directory / ".deceptenv_permissions.json"
    )
    if not yes and not perms.system_proxy_control and sys.stdin.isatty():
        ok = typer.confirm(
            f"Allow DeceptEnv to configure OS network proxy -> 127.0.0.1:{port} (auto-backed up)?",
            default=True,
        )
        if not ok:
            perms.update(
                network_inspection=perms.network_inspection,
                system_proxy_control=False,
                browser_isolation=perms.browser_isolation,
            )
            console.print(
                "[yellow]Cancelled OS proxy change per permission choice.[/yellow]"
            )
            raise typer.Exit(code=1)
    perms.update(
        network_inspection=perms.network_inspection,
        system_proxy_control=True,
        browser_isolation=perms.browser_isolation,
    )

    mgr = SystemProxyManager(config.canary_directory / ".deceptenv_sys_proxy.json")
    res = mgr.connect(proxy_port=port, allow_gui_prompt=not no_gui)
    if res.get("success"):
        console.print(
            f"[green]✔ {res.get('message', 'System proxy connected.')}[/green]"
        )
        return
    console.print(
        f"[yellow]! {res.get('error', 'Failed to connect system proxy.')}[/yellow]"
    )
    if res.get("auth_sandbox_blocked"):
        console.print(
            "[cyan]Hint: Run 'deceptenv protect-chrome' or 'deceptenv protect-firefox' (no -60008 auth required), or run 'deceptenv connect-proxy' in macOS Terminal.app.[/cyan]"
        )
    raise typer.Exit(code=1)


@app.command()
def unproxy(
    port: int = typer.Option(
        8888, "--port", "-p", min=1, max=65535, help="Local filter proxy port."
    ),
    gui: bool = typer.Option(
        False,
        "--gui",
        help="Allow OS elevation prompt if network settings require auth.",
    ),
) -> None:
    """Disconnect DeceptEnv's OS system proxy and restore original settings."""
    config = load_config()
    mgr = SystemProxyManager(config.canary_directory / ".deceptenv_sys_proxy.json")
    res = mgr.disconnect(proxy_port=port, allow_gui_prompt=gui)
    if res.get("success"):
        console.print(
            f"[green]✔ {res.get('message', 'System proxy disconnected.')}[/green]"
        )
        return
    console.print(
        f"[yellow]! {res.get('error', 'Failed to restore system proxy.')}[/yellow]"
    )
    raise typer.Exit(code=1)


@app.command(name="protect-chrome")
def protect_chrome(
    proxy_port: int = typer.Option(
        8888, "--proxy-port", min=1, max=65535, help="Local filter proxy port."
    ),
    dashboard_port: int = typer.Option(
        8080, "--dashboard-port", min=1, max=65535, help="Web dashboard port."
    ),
) -> None:
    """Launch an isolated Chrome/Chromium window routed through DeceptEnv with zero password."""
    config = load_config()
    res = launch_protected_browser(
        proxy_port=proxy_port,
        dashboard_url=f"http://127.0.0.1:{dashboard_port}",
        profile_base_dir=config.canary_directory,
        browser="chrome",
    )
    if res.get("success"):
        console.print(f"[green]✔ {res.get('message')}[/green]")
        return
    console.print(f"[bold red]✘ {res.get('error')}[/bold red]")
    raise typer.Exit(code=1)


@app.command(name="protect-firefox")
def protect_firefox(
    proxy_port: int = typer.Option(
        8888, "--proxy-port", min=1, max=65535, help="Local filter proxy port."
    ),
    dashboard_port: int = typer.Option(
        8080, "--dashboard-port", min=1, max=65535, help="Web dashboard port."
    ),
) -> None:
    """Launch an isolated Firefox window routed through DeceptEnv with zero password."""
    config = load_config()
    res = launch_protected_browser(
        proxy_port=proxy_port,
        dashboard_url=f"http://127.0.0.1:{dashboard_port}",
        profile_base_dir=config.canary_directory,
        browser="firefox",
    )
    if res.get("success"):
        console.print(f"[green]✔ {res.get('message')}[/green]")
        return
    console.print(f"[bold red]✘ {res.get('error')}[/bold red]")
    raise typer.Exit(code=1)


@app.command()
def doctor(
    port: int = typer.Option(
        8888, "--port", "-p", min=1, max=65535, help="Local filter proxy port to check."
    ),
) -> None:
    """Diagnose OS network proxy permissions (-60008 check), Firefox/Chrome support, and consent."""
    config = load_config()
    sp = SystemProxyManager(
        config.canary_directory / ".deceptenv_sys_proxy.json"
    ).get_status(port)
    perms = NetworkSecurityPermissions(
        config.canary_directory / ".deceptenv_permissions.json"
    ).snapshot()
    browsers = find_supported_browsers()

    table = Table(title="DeceptEnv Network & Security Diagnostics")
    table.add_column("Check", style="cyan")
    table.add_column("Status / Value", style="white")
    table.add_row(
        "OS Network Proxy",
        f"CONNECTED ({sp['service']} -> 127.0.0.1:{port})"
        if sp["connected"]
        else f"DISCONNECTED ({sp['service']})",
    )
    table.add_row(
        "macOS Auth (-60008)",
        "[yellow]Restricted shell sandbox detected (-60008)[/yellow]"
        if sp.get("auth_sandbox_blocked")
        else "[green]OK (AuthorizationCreate permitted)[/green]",
    )
    table.add_row(
        "Installed Browsers",
        ", ".join(f"{b['name']} [{b['engine']}]" for b in browsers) or "None detected",
    )
    table.add_row(
        "Saved Permissions",
        f"mode={perms['mode']} (net={perms['network_inspection']}, sys_proxy={perms['system_proxy_control']}, browser={perms['browser_isolation']})",
    )
    table.add_row("Canary Directory", str(config.canary_directory))
    console.print(table)
    console.print(f"[dim]{sp.get('preflight_note', '')}[/dim]")


if __name__ == "__main__":
    app()
