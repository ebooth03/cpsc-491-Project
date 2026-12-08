from collections.abc import Callable

from scan_engine.authorization import require_authorized_target
from scan_engine.host_discovery import discover_host
from scan_engine.models import HostResult, ScanResult
from scan_engine.service_detector import detect_service
from scan_engine.tcp_scanner import scan_tcp_range
from scan_engine.validator import validate_scan_config


class ScanEngine:
    """
    Coordinates the Scan Engine pipeline.

    The engine validates the scan configuration, performs host
    discovery, scans TCP ports, identifies services on open ports,
    and returns a structured ScanResult.
    """

    def scan(
        self,
        target: str,
        start_port: int,
        end_port: int,
        timeout: float = 0.5,
        *,
        authorization_acknowledged: bool = False,
        progress_callback: Callable[[int | None, int, str], None] | None = None,
    ) -> ScanResult:
        try:
            # Validate input before performing network operations.
            validate_scan_config(
                target=target,
                start_port=start_port,
                end_port=end_port,
                timeout=timeout,
            )

            require_authorized_target(target, authorization_acknowledged)

            # Determine whether the target appears reachable.
            if progress_callback is not None:
                progress_callback(None, 0, "Discovering host")

            host_state = discover_host(
                target=target,
                timeout=timeout,
            )

            # If host discovery cannot confirm the host is reachable,
            # return the discovery result without performing a port scan.
            if host_state != "reachable":
                host_result = HostResult(
                    address=target,
                    state=host_state,
                    services=[],
                )

                return ScanResult(
                    target=target,
                    status="completed",
                    hosts=[host_result],
                )

            # Scan the requested TCP port range.
            open_ports = scan_tcp_range(
                target=target,
                start_port=start_port,
                end_port=end_port,
                timeout=timeout,
                **({"progress_callback": progress_callback} if progress_callback is not None else {}),
            )

            if progress_callback is not None:
                progress_callback(None, 99, "Identifying services")

            # Identify the likely service for each open port.
            services = [
                detect_service(port)
                for port in open_ports
            ]

            host_result = HostResult(
                address=target,
                state="reachable",
                services=services,
            )

            return ScanResult(
                target=target,
                status="completed",
                hosts=[host_result],
            )

        except ValueError as exc:
            return ScanResult(
                target=target,
                status="failed",
                error=str(exc),
            )

        except OSError as exc:
            return ScanResult(
                target=target,
                status="failed",
                error=f"Network error: {exc}",
            )