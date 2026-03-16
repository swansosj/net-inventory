#!/usr/bin/env python3
"""
Pre-flight test for scan_network.py

Verifies all dependencies are met and performs a lightweight localhost-only
scan to confirm everything works end-to-end. Does NOT scan any external hosts.

Usage:
    sudo python3 test_scan.py
"""

import os
import shutil
import sys
import tempfile
from pathlib import Path

PASS = "PASS"
FAIL = "FAIL"
WARN = "WARN"

results = []


def check(name, status, detail=""):
    """Record a check result."""
    results.append((name, status, detail))
    symbol = {"PASS": "[+]", "FAIL": "[-]", "WARN": "[!]"}[status]
    msg = f"  {symbol} {name}"
    if detail:
        msg += f" — {detail}"
    print(msg)


def test_python_version():
    v = sys.version_info
    if v >= (3, 6):
        check("Python version", PASS, f"{v.major}.{v.minor}.{v.micro}")
    else:
        check("Python version", FAIL, f"{v.major}.{v.minor}.{v.micro} (need 3.6+)")


def test_python_nmap_import():
    try:
        import nmap
        check("python-nmap import", PASS, f"version {nmap.__version__}" if hasattr(nmap, "__version__") else "")
    except ImportError:
        check("python-nmap import", FAIL, "pip install python-nmap")


def test_fpdf2_import():
    try:
        from fpdf import FPDF
        import fpdf
        version = getattr(fpdf, "__version__", "unknown")
        check("fpdf2 import", PASS, f"version {version}")
    except ImportError:
        check("fpdf2 import", FAIL, "pip install fpdf2")


def test_nmap_binary():
    nmap_path = shutil.which("nmap")
    if nmap_path:
        check("nmap binary", PASS, nmap_path)
    else:
        check("nmap binary", FAIL, "nmap not found in PATH")


def test_nmap_version():
    import subprocess
    try:
        result = subprocess.run(["nmap", "--version"], capture_output=True, text=True, timeout=10)
        version_line = result.stdout.strip().split("\n")[0]
        check("nmap version", PASS, version_line)
    except Exception as e:
        check("nmap version", FAIL, str(e))


def test_root_privileges():
    if os.geteuid() == 0:
        check("Root privileges", PASS, "running as root")
    else:
        check("Root privileges", WARN, "not root — SYN/UDP/OS scans will fail; run with sudo")


def test_scan_network_import():
    try:
        import importlib.util
        spec = importlib.util.spec_from_file_location("scan_network", Path(__file__).parent / "scan_network.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        check("scan_network.py import", PASS, "no syntax errors")
        return mod
    except Exception as e:
        check("scan_network.py import", FAIL, str(e))
        return None


def test_usable_hosts():
    """Test the CIDR usable host calculation."""
    from scan_network import calc_usable_hosts

    tests = [
        ("192.168.0.0/24", 254),    # 256 - 2
        ("10.0.0.0/16", 65534),     # 65536 - 2
        ("10.0.0.0/30", 2),         # 4 - 2
        ("10.0.0.0/31", 2),         # point-to-point, all usable
        ("10.0.0.1/32", 1),         # single host
        ("172.16.0.0/20", 4094),    # 4096 - 2
    ]

    all_passed = True
    for cidr, expected in tests:
        result = calc_usable_hosts(cidr)
        if result != expected:
            check("Usable host calc", FAIL, f"{cidr}: expected {expected}, got {result}")
            all_passed = False
            break

    if all_passed:
        check("Usable host calc", PASS, f"{len(tests)} CIDR calculations correct")


def test_classify_device():
    """Test the device classification logic with known inputs."""
    from scan_network import classify_device

    tests = [
        # (open_ports, os_name, vendor, services, expected_contains)
        ([22, 80], "Linux 5.4", "Dell", ["ssh OpenSSH 8.2"], "Server"),
        ([80, 443], "Windows Server 2019", "", ["http Microsoft IIS"], "Server"),
        ([22], "Windows 10", "", ["ssh"], "Workstation"),
        ([161], "", "Cisco", ["snmp"], "Network Device"),
        ([80, 443], "", "Palo Alto Networks", ["http"], "Firewall"),
        ([], "Mac OS X", "Apple", [], "Workstation"),
        # Verify "ios" in "bios" does NOT trigger Network Device
        ([22], "Some device with bios info", "", ["ssh"], "Host"),
        # Verify Cisco IOS does trigger Network Device
        ([22, 161], "Cisco IOS 15.1", "", ["ssh snmp"], "Network Device"),
    ]

    all_passed = True
    for ports, os_name, vendor, services, expected in tests:
        result = classify_device(ports, os_name, vendor, services)
        if expected.lower() not in result.lower():
            check("classify_device", FAIL, f"Expected '{expected}' in '{result}' for '{os_name}' vendor='{vendor}'")
            all_passed = False
            break

    if all_passed:
        check("classify_device logic", PASS, f"{len(tests)} test cases passed")


def test_is_scan_local():
    """Test local vs remote network detection."""
    from scan_network import is_scan_local
    import socket

    # 127.0.0.0/8 should always be local
    result_loopback = is_scan_local("127.0.0.0/8")

    # A clearly unreachable network should be remote
    result_remote = is_scan_local("203.0.113.0/24")  # TEST-NET-3, RFC 5737

    if result_loopback:
        check("is_scan_local (loopback)", PASS, "127.0.0.0/8 detected as local")
    else:
        check("is_scan_local (loopback)", WARN, "127.0.0.0/8 not detected as local (may vary by OS)")

    if not result_remote:
        check("is_scan_local (remote)", PASS, "203.0.113.0/24 detected as remote")
    else:
        check("is_scan_local (remote)", WARN, "203.0.113.0/24 unexpectedly detected as local")


def test_oui_lookup():
    from scan_network import lookup_oui

    tests = [
        ("00:50:56:AA:BB:CC", "VMware"),
        ("D4:BE:D9:11:22:33", "Dell"),
        ("00:1C:B3:44:55:66", "Apple"),
        ("FF:FF:FF:FF:FF:FF", ""),  # Unknown
    ]

    all_passed = True
    for mac, expected in tests:
        result = lookup_oui(mac)
        if result != expected:
            check("OUI lookup", FAIL, f"Expected '{expected}' for {mac}, got '{result}'")
            all_passed = False
            break

    if all_passed:
        check("OUI lookup", PASS, f"{len(tests)} lookups correct")


def test_report_generation():
    """Test that Markdown, CSV, and PDF report generation works with mock data."""
    from scan_network import generate_markdown, generate_csv, generate_pdf

    mock_devices = [
        {
            "ip": "192.168.1.1",
            "hostname": "router.local",
            "mac_address": "00:1A:2B:33:44:55",
            "mac_vendor": "Cisco",
            "device_type": "Network Device",
            "make": "Cisco",
            "model": "",
            "os": "Cisco IOS 15.1",
            "os_version": "15.1",
            "open_ports": ["22/tcp", "80/tcp", "161/udp"],
            "services": ["22/tcp: ssh (Cisco SSH 2.0)", "80/tcp: http", "161/udp: snmp"],
        },
        {
            "ip": "192.168.1.10",
            "hostname": "webserver",
            "mac_address": "D4:BE:D9:11:22:33",
            "mac_vendor": "Dell",
            "device_type": "Server",
            "make": "Dell",
            "model": "",
            "os": "Linux 5.4",
            "os_version": "5.X",
            "open_ports": ["22/tcp", "80/tcp", "443/tcp"],
            "services": ["22/tcp: ssh (OpenSSH 8.2)", "80/tcp: http (Apache 2.4.41)", "443/tcp: https"],
        },
    ]
    mock_scan_info = {
        "args": "nmap -sS -sU -PE -sV -O 192.168.1.0/24",
        "target": "192.168.1.0/24",
        "start_time": "2025-01-01 12:00:00",
        "elapsed": "45.2",
        "hosts_up": "2",
        "hosts_usable": "254",
        "scan_local": True,
    }

    with tempfile.TemporaryDirectory() as tmpdir:
        md_path = Path(tmpdir) / "test_report.md"
        csv_path = Path(tmpdir) / "test_report.csv"
        pdf_path = Path(tmpdir) / "test_report.pdf"

        try:
            generate_markdown(mock_devices, mock_scan_info, md_path)
            generate_csv(mock_devices, csv_path)
            generate_pdf(mock_devices, mock_scan_info, pdf_path)

            md_content = md_path.read_text()
            csv_content = csv_path.read_text()

            # Verify markdown content
            assert "192.168.1.1" in md_content
            assert "192.168.1.10" in md_content
            assert "Network Device" in md_content
            assert "Server" in md_content
            assert "254 usable" in md_content

            # Verify CSV content
            assert "192.168.1.1" in csv_content
            assert "Dell" in csv_content

            # Verify PDF was created and has content
            assert pdf_path.exists()
            pdf_size = pdf_path.stat().st_size
            assert pdf_size > 0

            md_size = md_path.stat().st_size
            csv_size = csv_path.stat().st_size
            check("Report generation", PASS,
                  f"Markdown: {md_size}B, CSV: {csv_size}B, PDF: {pdf_size}B")

        except Exception as e:
            check("Report generation", FAIL, str(e))


def test_localhost_scan():
    """Perform a lightweight scan of localhost only (127.0.0.1)."""
    try:
        import nmap
    except ImportError:
        check("Localhost scan", FAIL, "python-nmap not available")
        return

    nm = nmap.PortScanner()

    # Use a simple TCP connect scan (-sT) which doesn't require root
    try:
        print("\n  [*] Running lightweight localhost scan (this takes a few seconds)...")
        nm.scan(hosts="127.0.0.1", ports="22,80,443", arguments="-sT -sV --open")

        hosts = nm.all_hosts()
        if hosts:
            host = nm[hosts[0]]
            state = host.state()
            protocols = host.all_protocols()
            open_ports = []
            for proto in protocols:
                for port in host[proto]:
                    if host[proto][port]["state"] == "open":
                        open_ports.append(f"{port}/{proto}")

            port_str = ", ".join(open_ports) if open_ports else "none"
            check("Localhost scan", PASS, f"host {state}, open ports: {port_str}")
        else:
            check("Localhost scan", WARN, "localhost not reported (may need sudo)")

    except nmap.PortScannerError as e:
        if "root" in str(e).lower() or "permission" in str(e).lower():
            check("Localhost scan", WARN, "needs root for this scan type")
        else:
            check("Localhost scan", FAIL, str(e))
    except Exception as e:
        check("Localhost scan", FAIL, str(e))


def main():
    print("=" * 60)
    print("  Network Inventory Scanner — Pre-flight Check")
    print("=" * 60)
    print()

    print("Checking dependencies...")
    test_python_version()
    test_python_nmap_import()
    test_fpdf2_import()
    test_nmap_binary()
    test_nmap_version()
    test_root_privileges()

    print("\nChecking scan_network.py...")
    mod = test_scan_network_import()

    if mod:
        print("\nRunning unit tests...")
        test_usable_hosts()
        test_classify_device()
        test_oui_lookup()
        test_is_scan_local()
        test_report_generation()

    print("\nRunning scan test...")
    test_localhost_scan()

    # Summary
    print("\n" + "=" * 60)
    passed = sum(1 for _, s, _ in results if s == PASS)
    warned = sum(1 for _, s, _ in results if s == WARN)
    failed = sum(1 for _, s, _ in results if s == FAIL)
    total = len(results)

    print(f"  Results: {passed} passed, {warned} warnings, {failed} failed (out of {total})")

    if failed > 0:
        print("\n  Some checks FAILED. Fix the issues above before scanning.")
        print("=" * 60)
        sys.exit(1)
    elif warned > 0:
        print("\n  All checks passed with warnings. Scanner should work with sudo.")
        print("=" * 60)
        sys.exit(0)
    else:
        print("\n  All checks passed. Ready to scan!")
        print("=" * 60)
        sys.exit(0)


if __name__ == "__main__":
    main()
