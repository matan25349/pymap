#!/usr/bin/env python3

import argparse
import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed


COMMON_SERVICES = {
    20: "FTP Data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    135: "MSRPC",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1521: "Oracle",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "HTTP Proxy",
    8443: "HTTPS Alternate",
}


def parse_ports(port_string: str) -> list[int]:
    """Convert input such as '22,80,443,8000-8100' into a port list."""
    ports = set()

    for section in port_string.split(","):
        section = section.strip()

        if not section:
            continue

        if "-" in section:
            start_text, end_text = section.split("-", 1)
            start = int(start_text)
            end = int(end_text)

            if start > end:
                raise ValueError(f"Invalid range: {section}")

            ports.update(range(start, end + 1))
        else:
            ports.add(int(section))

    invalid_ports = [port for port in ports if not 1 <= port <= 65535]

    if invalid_ports:
        raise ValueError(
            f"Ports must be between 1 and 65535: {invalid_ports}"
        )

    return sorted(ports)


def resolve_target(target: str) -> str:
    """Resolve a hostname and validate the resulting IP address."""
    ip = socket.gethostbyname(target)
    ipaddress.ip_address(ip)
    return ip


def get_service_name(port: int) -> str:
    if port in COMMON_SERVICES:
        return COMMON_SERVICES[port]

    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


def grab_banner(ip: str, port: int, timeout: float) -> str:
    """Attempt a small, non-invasive banner read."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            sock.settimeout(timeout)

            if port in {80, 8080, 8000, 8888}:
                request = (
                    f"HEAD / HTTP/1.0\r\n"
                    f"Host: {ip}\r\n"
                    f"User-Agent: PythonScanner\r\n\r\n"
                )
                sock.sendall(request.encode())

            banner = sock.recv(256)
            return banner.decode(errors="replace").strip().replace("\n", " ")
    except (socket.timeout, ConnectionError, OSError):
        return ""


def scan_port(
    ip: str,
    port: int,
    timeout: float,
    use_banners: bool,
) -> dict | None:
    """Perform a TCP connect scan against one port."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            result = sock.connect_ex((ip, port))

        if result != 0:
            return None

        banner = grab_banner(ip, port, timeout) if use_banners else ""

        return {
            "port": port,
            "service": get_service_name(port),
            "banner": banner,
        }

    except OSError:
        return None


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Simple authorized TCP port scanner"
    )

    parser.add_argument(
        "target",
        help="Hostname or IPv4 address",
    )

    parser.add_argument(
        "-p",
        "--ports",
        default="1-1024",
        help='Ports to scan, for example: "22,80,443,8000-8100"',
    )

    parser.add_argument(
        "-t",
        "--timeout",
        type=float,
        default=0.5,
        help="Connection timeout in seconds",
    )

    parser.add_argument(
        "-w",
        "--workers",
        type=int,
        default=100,
        help="Maximum number of concurrent workers",
    )

    parser.add_argument(
        "-sV",
        "--service-version",
        action="store_true",
        help="Attempt basic banner detection",
    )

    args = parser.parse_args()

    try:
        ip = resolve_target(args.target)
        ports = parse_ports(args.ports)
    except (socket.gaierror, ValueError) as error:
        parser.error(str(error))

    workers = max(1, min(args.workers, 500))

    print(f"Scanning {args.target} ({ip})")
    print(f"Ports: {len(ports)}")
    print("-" * 70)
    print(f"{'PORT':<12}{'STATE':<12}{'SERVICE':<20}BANNER")

    open_ports = []

    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {
            executor.submit(
                scan_port,
                ip,
                port,
                args.timeout,
                args.service_version,
            ): port
            for port in ports
        }

        for future in as_completed(futures):
            result = future.result()

            if result:
                open_ports.append(result)

    for result in sorted(open_ports, key=lambda item: item["port"]):
        port_text = f"{result['port']}/tcp"
        banner = result["banner"][:80]

        print(
            f"{port_text:<12}"
            f"{'open':<12}"
            f"{result['service']:<20}"
            f"{banner}"
        )

    print("-" * 70)
    print(f"Scan complete. {len(open_ports)} open TCP port(s) found.")


if __name__ == "__main__":
    main()