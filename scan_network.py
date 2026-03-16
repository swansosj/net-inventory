#!/usr/bin/env python3
"""
Network Inventory Scanner

Scans a network using nmap (via python-nmap) and produces a device inventory
report in Markdown, CSV, and PDF formats.

Protocols scanned: ICMP, SSH (22), HTTP (80), HTTPS (443), SNMP (161/udp)

Usage:
    sudo python3 scan_network.py 192.168.0.0/24
    sudo python3 scan_network.py 10.0.0.0/24 -o results
"""

import argparse
import csv
import ipaddress
import shutil
import socket
import sys
from datetime import datetime
from pathlib import Path

try:
    import nmap
except ImportError:
    print("ERROR: python-nmap is not installed.")
    print("Install it with: pip install python-nmap")
    sys.exit(1)

try:
    from fpdf import FPDF
except ImportError:
    print("ERROR: fpdf2 is not installed.")
    print("Install it with: pip install fpdf2")
    sys.exit(1)


# Ports to scan
TCP_PORTS = "22,80,443"
UDP_PORTS = "161"

# Known OUI prefixes (first 3 octets) mapped to manufacturer
# Supplements nmap's own MAC vendor database
OUI_LOOKUP = {
    "00:50:56": "VMware",
    "00:0C:29": "VMware",
    "00:1C:42": "Parallels",
    "08:00:27": "Oracle VirtualBox",
    "00:15:5D": "Microsoft Hyper-V",
    "B8:27:EB": "Raspberry Pi Foundation",
    "DC:A6:32": "Raspberry Pi Foundation",
    "E4:5F:01": "Raspberry Pi Foundation",
    "00:1A:2B": "Cisco",
    "00:1B:54": "Cisco",
    "00:26:CB": "Cisco",
    "AC:F2:C5": "Cisco",
    "F4:CF:E2": "Cisco",
    "00:1E:68": "Cisco",
    "00:14:1B": "Cisco",
    "00:17:94": "Cisco",
    "3C:5A:B4": "Google",
    "F4:F5:D8": "Google",
    "94:B4:0F": "HP",
    "3C:D9:2B": "HP",
    "00:1A:4B": "HP",
    "EC:B1:D7": "HP",
    "2C:44:FD": "HP",
    "00:25:B3": "HP",
    "44:31:92": "HP",
    "00:1F:29": "HP",
    "A4:5D:36": "HP",
    "00:11:0A": "HP",
    "D4:BE:D9": "Dell",
    "00:14:22": "Dell",
    "18:66:DA": "Dell",
    "F8:DB:88": "Dell",
    "B0:83:FE": "Dell",
    "24:6E:96": "Dell",
    "F0:1F:AF": "Dell",
    "00:1E:C9": "Dell",
    "34:17:EB": "Dell",
    "00:0D:56": "Dell",
    "7C:2F:80": "Juniper Networks",
    "88:E0:F3": "Juniper Networks",
    "00:05:85": "Juniper Networks",
    "28:C6:3F": "Meraki",
    "00:18:0A": "Meraki",
    "E8:ED:F3": "Meraki",
    "AC:17:C8": "Meraki",
    "00:1C:B3": "Apple",
    "3C:07:54": "Apple",
    "A8:60:B6": "Apple",
    "F0:D1:A9": "Apple",
    "DC:56:E7": "Apple",
    "00:03:93": "Apple",
    "70:56:81": "Apple",
    "14:99:E2": "Apple",
    "10:DD:B1": "Apple",
    "AC:BC:32": "Apple",
    "BC:D0:74": "Apple",
    "00:25:00": "Apple",
    "4C:32:75": "Apple",
    "00:0A:95": "Apple",
    "68:5B:35": "Apple",
    "F4:5C:89": "Apple",
    "B8:AE:ED": "Ubiquiti",
    "24:5A:4C": "Ubiquiti",
    "04:18:D6": "Ubiquiti",
    "FC:EC:DA": "Ubiquiti",
    "78:8A:20": "Ubiquiti",
    "18:E8:29": "Ubiquiti",
    "00:27:22": "Ubiquiti",
    "80:2A:A8": "Ubiquiti",
    "44:D9:E7": "Ubiquiti",
    "74:AC:B9": "Ubiquiti",
    "F0:9F:C2": "Ubiquiti",
    "68:72:51": "Ubiquiti",
    "E0:63:DA": "Ubiquiti",
    "24:A4:3C": "Ubiquiti",
    "00:1B:21": "Intel",
    "00:15:17": "Intel",
    "00:13:20": "Intel",
    "3C:97:0E": "Wistron (Lenovo)",
    "00:06:1B": "Notebook (Lenovo)",
    "00:09:2D": "HTC",
    "94:65:2D": "OnePlus",
    "30:07:4D": "Samsung",
    "00:26:37": "Samsung",
    "D0:22:BE": "Palo Alto Networks",
    "00:1B:17": "Palo Alto Networks",
    "00:86:9C": "Palo Alto Networks",
    "08:66:98": "Palo Alto Networks",
    "00:90:FB": "Portwell (Palo Alto)",
    "EC:68:81": "Palo Alto Networks",
    "3C:2C:30": "Palo Alto Networks",
    "B4:0C:25": "Palo Alto Networks",
    "00:1B:78": "Hewlett-Packard",
    "3C:4A:92": "Hewlett-Packard",
    "D8:D3:85": "Hewlett-Packard",
    "94:57:A5": "Hewlett-Packard",
    "00:21:5A": "Hewlett-Packard",
    "2C:27:D7": "Hewlett-Packard",
    "A0:D3:C1": "Hewlett-Packard",
    "00:23:7D": "Hewlett-Packard",
    "00:18:FE": "Hewlett-Packard",
    "C8:B5:AD": "Hewlett-Packard",
    "94:18:82": "Hewlett-Packard",
    "E4:11:5B": "Hewlett-Packard",
    "D4:C9:EF": "Hewlett-Packard",
    "00:50:FC": "Edimax",
    "00:17:31": "Asus",
    "00:1D:60": "ASUSTek",
    "1C:87:2C": "ASUSTek",
    "D8:50:E6": "ASUSTek",
    "74:D0:2B": "ASUSTek",
    "04:D4:C4": "ASUSTek",
    "B0:6E:BF": "ASUSTek",
    "F0:2F:74": "ASUSTek",
    "AC:9E:17": "ASUSTek",
}


def calc_usable_hosts(target):
    """Calculate the number of usable host addresses for a network CIDR.

    Excludes the network and broadcast addresses for networks with a prefix
    length of /30 or shorter. For /31 and /32 (point-to-point and single host),
    all addresses are usable per RFC 3021.
    """
    try:
        network = ipaddress.ip_network(target, strict=False)
        total = network.num_addresses
        if network.prefixlen <= 30:
            return total - 2  # subtract network + broadcast
        return total  # /31 point-to-point or /32 single host
    except ValueError:
        return None  # not a valid CIDR, likely a single host


def is_scan_local(target):
    """Determine if the scan target is on a local (directly attached) network.

    Returns True if any local interface IP falls within the target CIDR,
    meaning we are on the same broadcast domain and can see MAC addresses.
    Returns False (remote scan) if we are scanning across a router, where
    Layer 2 information (MAC, vendor) will not be available.
    """
    try:
        network = ipaddress.ip_network(target, strict=False)
    except ValueError:
        # Single host or invalid — treat as remote to be safe
        return False

    try:
        hostname = socket.gethostname()
        local_ips = socket.getaddrinfo(hostname, None, socket.AF_INET)
        for info in local_ips:
            ip = ipaddress.ip_address(info[4][0])
            if ip in network:
                return True
    except (socket.gaierror, OSError):
        pass

    # Fallback: also check common interface discovery via connecting to target
    try:
        target_ip = str(next(network.hosts()))
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0)
        s.connect((target_ip, 1))  # doesn't actually send — just resolves route
        local_ip = ipaddress.ip_address(s.getsockname()[0])
        s.close()
        if local_ip in network:
            return True
    except (OSError, StopIteration):
        pass

    return False


def check_dependencies():
    """Verify nmap binary is installed and accessible."""
    if not shutil.which("nmap"):
        print("ERROR: nmap is not installed or not in PATH.")
        print("Install it with:")
        print("  macOS:  brew install nmap")
        print("  Ubuntu: sudo apt install nmap")
        print("  RHEL:   sudo yum install nmap")
        sys.exit(1)


def run_nmap_scan(target):
    """Run nmap scan using python-nmap and return the scanner object."""
    print(f"[*] Starting nmap scan of {target}")
    print(f"[*] Scanning TCP ports: {TCP_PORTS}")
    print(f"[*] Scanning UDP ports: {UDP_PORTS}")
    print(f"[*] Performing OS detection and service version detection")
    print(f"[*] This may take several minutes depending on network size...\n")

    nm = nmap.PortScanner()

    # -sS: TCP SYN scan, -sU: UDP scan, -PE: ICMP ping
    # -sV: service version detection, -O: OS detection
    # --osscan-guess: aggressive OS guessing
    scan_args = "-sS -sU -PE -sV -O --osscan-guess --open"

    try:
        nm.scan(
            hosts=target,
            ports=f"T:{TCP_PORTS},U:{UDP_PORTS}",
            arguments=scan_args,
            timeout=1800,
        )
    except nmap.PortScannerError as e:
        error_msg = str(e)
        if "root" in error_msg.lower() or "permission" in error_msg.lower():
            print("ERROR: This scan requires root/admin privileges.")
            print("Run with: sudo python3 scan_network.py <target>")
        else:
            print(f"ERROR: nmap scan failed: {error_msg}")
        sys.exit(1)
    except Exception as e:
        print(f"ERROR: Scan failed: {e}")
        sys.exit(1)

    return nm


def lookup_oui(mac_address):
    """Look up manufacturer from MAC address OUI prefix."""
    if not mac_address:
        return ""
    prefix = mac_address.upper()[:8]
    return OUI_LOOKUP.get(prefix, "")


def classify_device(open_ports, os_name, vendor_from_mac, service_info):
    """Infer device type from open ports, OS, and vendor information."""
    os_lower = os_name.lower() if os_name else ""
    vendor_lower = vendor_from_mac.lower() if vendor_from_mac else ""
    services_lower = " ".join(service_info).lower()

    # Check for network infrastructure devices
    network_vendors = [
        "cisco", "juniper", "meraki", "aruba", "ubiquiti",
        "palo alto", "fortinet", "netgear", "tp-link", "mikrotik",
        "brocade", "arista", "extreme", "ruckus", "sonicwall",
    ]
    if any(v in vendor_lower for v in network_vendors):
        if 161 in open_ports:
            return "Network Device"
        if any(v in vendor_lower for v in ["palo alto", "fortinet", "sonicwall"]):
            return "Firewall/Security Appliance"
        return "Network Device"

    # Use specific "cisco ios" to avoid matching "bios" or Apple "iOS"
    if "cisco ios" in os_lower or "cisco adaptive" in os_lower or "cisco nx-os" in os_lower:
        return "Network Device"
    if "junos" in os_lower:
        return "Network Device"

    # Check for printers
    if "printer" in services_lower or "jetdirect" in services_lower:
        return "Printer"

    # Check for servers
    if "server" in os_lower or "esxi" in os_lower or "vmware" in os_lower:
        return "Server"
    if 22 in open_ports and (80 in open_ports or 443 in open_ports):
        if "linux" in os_lower or "ubuntu" in os_lower or "centos" in os_lower:
            return "Server"

    # Check for workstations/desktops
    if "windows" in os_lower:
        if "server" in os_lower:
            return "Server"
        return "Workstation"

    if "mac os" in os_lower or "macos" in os_lower or "apple" in vendor_lower:
        return "Workstation"

    if "linux" in os_lower:
        if 80 in open_ports or 443 in open_ports:
            return "Server"
        return "Workstation/Server"

    # Raspberry Pi
    if "raspberry" in vendor_lower:
        return "Single-Board Computer"

    # Virtual machines
    if "vmware" in vendor_lower or "virtualbox" in vendor_lower or "hyper-v" in vendor_lower:
        return "Virtual Machine"

    # IP phones
    if "phone" in services_lower or "sip" in services_lower:
        return "IP Phone"

    # Fallback based on open ports
    if open_ports:
        if 161 in open_ports and not (80 in open_ports or 443 in open_ports or 22 in open_ports):
            return "Network Device"
        return "Host"

    return "Unknown"


def parse_scan_results(nm, target, scan_start_time):
    """Parse python-nmap scan results into a list of device dictionaries."""
    devices = []
    scan_info = {}

    # Get scan metadata
    scan_info["args"] = nm.command_line()
    scan_info["target"] = target
    scan_info["start_time"] = scan_start_time.strftime("%Y-%m-%d %H:%M:%S")

    scanstats = nm.scanstats()
    scan_info["elapsed"] = scanstats.get("elapsed", "")
    scan_info["hosts_up"] = scanstats.get("uphosts", "0")

    # Calculate usable hosts from the CIDR instead of nmap's raw total
    usable = calc_usable_hosts(target)
    if usable is not None:
        scan_info["hosts_usable"] = str(usable)
    else:
        scan_info["hosts_usable"] = scanstats.get("totalhosts", "0")

    for host_ip in nm.all_hosts():
        host = nm[host_ip]

        if host.state() != "up":
            continue

        device = {
            "ip": host_ip,
            "hostname": "",
            "mac_address": "",
            "mac_vendor": "",
            "device_type": "",
            "make": "",
            "model": "",
            "os": "",
            "os_version": "",
            "open_ports": [],
            "services": [],
        }

        # Hostname
        if host.hostname():
            device["hostname"] = host.hostname()

        # MAC address
        addresses = host.get("addresses", {})
        if "mac" in addresses:
            device["mac_address"] = addresses["mac"]

        # MAC vendor
        vendor_dict = host.get("vendor", {})
        if device["mac_address"] and device["mac_address"] in vendor_dict:
            device["mac_vendor"] = vendor_dict[device["mac_address"]]

        # Open ports and services
        open_port_numbers = []
        service_info = []

        for proto in host.all_protocols():
            ports = host[proto].keys()
            for port_num in sorted(ports):
                port_data = host[proto][port_num]
                state = port_data.get("state", "")
                if state not in ("open", "open|filtered"):
                    continue

                open_port_numbers.append(port_num)
                svc_name = port_data.get("name", "")
                svc_product = port_data.get("product", "")
                svc_version = port_data.get("version", "")

                port_label = f"{port_num}/{proto}"
                svc_detail = svc_name
                if svc_product:
                    svc_detail += f" ({svc_product}"
                    if svc_version:
                        svc_detail += f" {svc_version}"
                    svc_detail += ")"

                device["open_ports"].append(port_label)
                service_info.append(f"{svc_name} {svc_product} {svc_version}")
                device["services"].append(f"{port_label}: {svc_detail}")

        # OS detection
        os_name = ""
        os_version = ""
        if "osmatch" in host:
            for osmatch in host["osmatch"]:
                os_name = osmatch.get("name", "")
                osclasses = osmatch.get("osclass", [])
                if osclasses:
                    best_class = osclasses[0]
                    os_version = best_class.get("osgen", "")
                    if not os_name:
                        os_name = best_class.get("osfamily", "")
                break  # Take the best (first) match

        device["os"] = os_name
        device["os_version"] = os_version

        # Determine make/vendor
        # Priority: MAC vendor from nmap > OUI lookup > OS-based inference
        make = device["mac_vendor"]
        if not make:
            make = lookup_oui(device["mac_address"])
        if not make:
            os_lower = os_name.lower()
            if "apple" in os_lower or "mac os" in os_lower or "macos" in os_lower:
                make = "Apple"
            elif "cisco" in os_lower:
                make = "Cisco"
            elif "juniper" in os_lower or "junos" in os_lower:
                make = "Juniper Networks"

        # Try to extract make from service banners using word-boundary-safe matches
        if not make:
            vendor_patterns = [
                "cisco", "juniper", "dell", "hewlett", "apple",
                "microsoft", "vmware", "ubiquiti", "fortinet",
                "palo alto", "aruba", "meraki",
            ]
            for info in service_info:
                info_lower = info.lower()
                for vendor_name in vendor_patterns:
                    if vendor_name in info_lower:
                        make = vendor_name.title()
                        break
                if make:
                    break

        device["make"] = make
        device["model"] = ""

        # Device type classification
        device["device_type"] = classify_device(
            open_port_numbers, os_name,
            make or device["mac_vendor"], service_info
        )

        devices.append(device)

    # Sort by IP address
    devices.sort(key=lambda d: tuple(int(x) for x in d["ip"].split(".")) if d["ip"] else (0,))

    return devices, scan_info


def generate_markdown(devices, scan_info, output_path):
    """Generate a Markdown report of the inventory."""
    lines = []
    lines.append("# Network Inventory Report\n")
    lines.append(f"**Target Network:** {scan_info.get('target', 'N/A')}\n")
    lines.append(f"**Scan Date:** {scan_info.get('start_time', 'N/A')}\n")
    lines.append(f"**Scan Command:** `{scan_info.get('args', 'N/A')}`\n")
    elapsed = scan_info.get("elapsed", "")
    if elapsed:
        lines.append(f"**Scan Duration:** {elapsed} seconds\n")
    hosts_up = scan_info.get("hosts_up", "?")
    hosts_usable = scan_info.get("hosts_usable", "?")
    lines.append(f"**Hosts Discovered:** {hosts_up} / {hosts_usable} usable addresses\n")
    lines.append(f"**Total Devices Found:** {len(devices)}\n")

    if not scan_info.get("scan_local", True):
        lines.append("> **Note — Remote Scan:** This scan was performed from a host on a")
        lines.append("> different subnet than the target network. MAC addresses are Layer 2")
        lines.append("> (local broadcast domain) only and are **not available** across routers.")
        lines.append("> As a result, the Make/Vendor, MAC Address, and device classification")
        lines.append("> fields may be incomplete. For a more complete inventory, run this scan")
        lines.append("> from a host directly connected to the target network.\n")

    # Scan limitations note
    lines.append("> **Scan Limitations:** This scan is limited to ICMP, SSH (22), HTTP (80),")
    lines.append("> HTTPS (443), and SNMP (161/UDP). Devices that do not respond to these")
    lines.append("> protocols or have host-based firewalls blocking all scanned ports may")
    lines.append("> not appear in this inventory. OS and device detection accuracy depends")
    lines.append("> on open ports and service banners available.\n")

    # Summary table
    lines.append("## Device Summary\n")
    type_counts = {}
    for d in devices:
        dt = d["device_type"] or "Unknown"
        type_counts[dt] = type_counts.get(dt, 0) + 1
    lines.append("| Device Type | Count |")
    lines.append("|-------------|-------|")
    for dt, count in sorted(type_counts.items()):
        lines.append(f"| {dt} | {count} |")
    lines.append("")

    # Full inventory table
    lines.append("## Device Inventory\n")
    lines.append("| IP Address | Hostname | Device Type | Make | Model | OS | OS Version | MAC Address | Open Ports |")
    lines.append("|------------|----------|-------------|------|-------|----|------------|-------------|------------|")

    for d in devices:
        ip = d["ip"]
        hostname = d["hostname"] or "—"
        device_type = d["device_type"] or "Unknown"
        make = d["make"] or "—"
        model = d["model"] or "—"
        os_name = d["os"] or "—"
        os_ver = d["os_version"] or "—"
        mac = d["mac_address"] or "—"
        ports = ", ".join(d["open_ports"]) if d["open_ports"] else "—"

        lines.append(f"| {ip} | {hostname} | {device_type} | {make} | {model} | {os_name} | {os_ver} | {mac} | {ports} |")

    lines.append("")

    # Detailed per-device info
    lines.append("## Device Details\n")
    for i, d in enumerate(devices, 1):
        lines.append(f"### {i}. {d['ip']} — {d['hostname'] or 'No hostname'}\n")
        lines.append(f"- **Device Type:** {d['device_type'] or 'Unknown'}")
        lines.append(f"- **Make:** {d['make'] or 'Unknown'}")
        lines.append(f"- **Model:** {d['model'] or 'Unknown'}")
        lines.append(f"- **OS:** {d['os'] or 'Unknown'}")
        lines.append(f"- **OS Version:** {d['os_version'] or 'Unknown'}")
        lines.append(f"- **MAC Address:** {d['mac_address'] or 'Unknown'}")
        if d["services"]:
            lines.append("- **Services:**")
            for svc in d["services"]:
                lines.append(f"  - {svc}")
        lines.append("")

    content = "\n".join(lines)
    output_path.write_text(content)
    print(f"[+] Markdown report saved: {output_path}")


def generate_csv(devices, output_path):
    """Generate a CSV report of the inventory."""
    fieldnames = [
        "IP Address",
        "Hostname",
        "Device Type",
        "Make",
        "Model",
        "OS",
        "OS Version",
        "MAC Address",
        "MAC Vendor",
        "Open Ports",
        "Services",
    ]

    with open(output_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for d in devices:
            writer.writerow({
                "IP Address": d["ip"],
                "Hostname": d["hostname"],
                "Device Type": d["device_type"],
                "Make": d["make"],
                "Model": d["model"],
                "OS": d["os"],
                "OS Version": d["os_version"],
                "MAC Address": d["mac_address"],
                "MAC Vendor": d["mac_vendor"],
                "Open Ports": ", ".join(d["open_ports"]),
                "Services": "; ".join(d["services"]),
            })

    print(f"[+] CSV report saved: {output_path}")


def _pdf_safe(text):
    """Replace Unicode characters unsupported by fpdf2's built-in fonts (latin-1)."""
    return (
        text
        .replace("\u2014", "-")   # em dash
        .replace("\u2013", "-")   # en dash
        .replace("\u2018", "'")   # left single quote
        .replace("\u2019", "'")   # right single quote
        .replace("\u201c", '"')   # left double quote
        .replace("\u201d", '"')   # right double quote
        .replace("\u2026", "...")  # ellipsis
        .replace("\u2022", "*")   # bullet
    )


class InventoryPDF(FPDF):
    """Custom PDF class with headers and footers for the inventory report."""

    def __init__(self, scan_info):
        super().__init__(orientation="L", format="letter")
        self.scan_info = scan_info

    def header(self):
        self.set_font("Helvetica", "B", 10)
        self.cell(0, 5, "Network Inventory Report", align="L")
        self.cell(0, 5, f"Target: {self.scan_info.get('target', '')}", align="R", new_x="LMARGIN", new_y="NEXT")
        self.set_draw_color(200, 200, 200)
        self.line(self.l_margin, self.get_y(), self.w - self.r_margin, self.get_y())
        self.ln(3)

    def footer(self):
        self.set_y(-15)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(128, 128, 128)
        scan_date = self.scan_info.get("start_time", "")
        self.cell(0, 10, f"Generated: {scan_date}", align="L")
        self.cell(0, 10, f"Page {self.page_no()}/{{nb}}", align="R")
        self.set_text_color(0, 0, 0)


def generate_pdf(devices, scan_info, output_path):
    """Generate a PDF report of the inventory matching the Markdown format."""
    pdf = InventoryPDF(scan_info)
    pdf.alias_nb_pages()
    pdf.set_auto_page_break(auto=True, margin=20)
    pdf.add_page()

    # --- Title ---
    pdf.set_font("Helvetica", "B", 18)
    pdf.cell(0, 12, "Network Inventory Report", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(2)

    # --- Scan Metadata ---
    pdf.set_font("Helvetica", "", 10)
    meta_items = [
        ("Target Network", scan_info.get("target", "N/A")),
        ("Scan Date", scan_info.get("start_time", "N/A")),
        ("Scan Duration", f"{scan_info.get('elapsed', 'N/A')} seconds"),
        ("Hosts Discovered", f"{scan_info.get('hosts_up', '?')} / {scan_info.get('hosts_usable', '?')} usable addresses"),
        ("Total Devices Found", str(len(devices))),
    ]
    for label, value in meta_items:
        pdf.set_font("Helvetica", "B", 10)
        pdf.cell(40, 6, f"{label}:", new_x="END")
        pdf.set_font("Helvetica", "", 10)
        pdf.cell(0, 6, _pdf_safe(f"  {value}"), new_x="LMARGIN", new_y="NEXT")
    pdf.ln(4)

    # --- Limitations / Notes ---
    notes = []
    if not scan_info.get("scan_local", True):
        notes.append(
            "Remote Scan: This scan was performed from a host on a different subnet "
            "than the target network. MAC addresses are Layer 2 only and are not "
            "available across routers. Make/Vendor, MAC Address, and device "
            "classification fields may be incomplete."
        )
    notes.append(
        "Scan Limitations: This scan is limited to ICMP, SSH (22), HTTP (80), "
        "HTTPS (443), and SNMP (161/UDP). Devices that do not respond to these "
        "protocols or have host-based firewalls blocking all scanned ports may "
        "not appear in this inventory."
    )
    pdf.set_font("Helvetica", "I", 8)
    pdf.set_text_color(80, 80, 80)
    for note in notes:
        pdf.multi_cell(0, 4, _pdf_safe(note), new_x="LMARGIN", new_y="NEXT")
        pdf.ln(1)
    pdf.set_text_color(0, 0, 0)
    pdf.ln(2)

    # --- Device Summary ---
    pdf.set_font("Helvetica", "B", 14)
    pdf.cell(0, 10, "Device Summary", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(1)

    type_counts = {}
    for d in devices:
        dt = d["device_type"] or "Unknown"
        type_counts[dt] = type_counts.get(dt, 0) + 1

    # Summary table
    col_w = [80, 30]
    pdf.set_font("Helvetica", "B", 9)
    pdf.set_fill_color(60, 60, 60)
    pdf.set_text_color(255, 255, 255)
    pdf.cell(col_w[0], 7, " Device Type", border=1, fill=True)
    pdf.cell(col_w[1], 7, " Count", border=1, fill=True, new_x="LMARGIN", new_y="NEXT")
    pdf.set_text_color(0, 0, 0)
    pdf.set_font("Helvetica", "", 9)

    fill = False
    for dt, count in sorted(type_counts.items()):
        if fill:
            pdf.set_fill_color(240, 240, 240)
        pdf.cell(col_w[0], 6, f" {dt}", border=1, fill=fill)
        pdf.cell(col_w[1], 6, f" {count}", border=1, fill=fill, new_x="LMARGIN", new_y="NEXT")
        fill = not fill

    pdf.ln(6)

    # --- Device Inventory Table ---
    pdf.set_font("Helvetica", "B", 14)
    pdf.cell(0, 10, "Device Inventory", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(1)

    # Column widths for landscape letter (usable width ~257mm with default margins)
    inv_cols = [30, 35, 30, 25, 20, 45, 20, 32, 20]
    inv_headers = ["IP Address", "Hostname", "Device Type", "Make", "Model", "OS", "OS Ver", "MAC Address", "Ports"]

    def draw_inventory_header():
        pdf.set_font("Helvetica", "B", 7)
        pdf.set_fill_color(60, 60, 60)
        pdf.set_text_color(255, 255, 255)
        for i, hdr in enumerate(inv_headers):
            pdf.cell(inv_cols[i], 7, f" {hdr}", border=1, fill=True)
        pdf.ln()
        pdf.set_text_color(0, 0, 0)

    draw_inventory_header()
    pdf.set_font("Helvetica", "", 7)

    fill = False
    for d in devices:
        # Check if we need a new page
        if pdf.get_y() > pdf.h - 25:
            pdf.add_page()
            draw_inventory_header()
            pdf.set_font("Helvetica", "", 7)
            fill = False

        if fill:
            pdf.set_fill_color(245, 245, 245)

        row = [
            d["ip"],
            d["hostname"] or "-",
            d["device_type"] or "Unknown",
            d["make"] or "-",
            d["model"] or "-",
            d["os"] or "-",
            d["os_version"] or "-",
            d["mac_address"] or "-",
            ", ".join(d["open_ports"]) if d["open_ports"] else "-",
        ]
        for i, val in enumerate(row):
            # Truncate long values to fit column
            max_chars = int(inv_cols[i] / 1.8)
            display_val = val[:max_chars] + "..." if len(val) > max_chars else val
            pdf.cell(inv_cols[i], 6, _pdf_safe(f" {display_val}"), border=1, fill=fill)
        pdf.ln()
        fill = not fill

    pdf.ln(6)

    # --- Device Details ---
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 14)
    pdf.cell(0, 10, "Device Details", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(2)

    for i, d in enumerate(devices, 1):
        # Check if we need a new page (estimate ~40mm per device)
        if pdf.get_y() > pdf.h - 50:
            pdf.add_page()

        pdf.set_font("Helvetica", "B", 11)
        hostname_display = d["hostname"] or "No hostname"
        pdf.cell(0, 8, f"{i}. {d['ip']}  -  {hostname_display}", new_x="LMARGIN", new_y="NEXT")

        detail_items = [
            ("Device Type", d["device_type"] or "Unknown"),
            ("Make", d["make"] or "Unknown"),
            ("Model", d["model"] or "Unknown"),
            ("OS", d["os"] or "Unknown"),
            ("OS Version", d["os_version"] or "Unknown"),
            ("MAC Address", d["mac_address"] or "Unknown"),
        ]

        for label, value in detail_items:
            pdf.set_font("Helvetica", "B", 9)
            pdf.cell(30, 5, f"  {label}:", new_x="END")
            pdf.set_font("Helvetica", "", 9)
            pdf.cell(0, 5, _pdf_safe(f"  {value}"), new_x="LMARGIN", new_y="NEXT")

        if d["services"]:
            pdf.set_font("Helvetica", "B", 9)
            pdf.cell(30, 5, "  Services:", new_x="LMARGIN", new_y="NEXT")
            pdf.set_font("Helvetica", "", 8)
            for svc in d["services"]:
                pdf.cell(0, 5, _pdf_safe(f"      {svc}"), new_x="LMARGIN", new_y="NEXT")

        pdf.ln(4)

    pdf.output(str(output_path))
    print(f"[+] PDF report saved: {output_path}")


def main():
    parser = argparse.ArgumentParser(
        description="Network Inventory Scanner - Scan a network and produce a device inventory.",
        epilog="Example: sudo python3 scan_network.py 192.168.0.0/24",
    )
    parser.add_argument(
        "target",
        help="Network to scan in CIDR notation (e.g., 192.168.0.0/24)",
    )
    parser.add_argument(
        "-o", "--output",
        default=None,
        help="Output file base name (default: inventory_<network>_<date>)",
    )
    args = parser.parse_args()

    check_dependencies()

    # Detect if we're scanning a local or remote subnet
    scan_local = is_scan_local(args.target)
    if not scan_local:
        print("[!] WARNING: Target network appears to be on a different subnet.")
        print("    MAC addresses are Layer 2 only — they are NOT visible across routers.")
        print("    The following fields will be limited or empty for remote hosts:")
        print("      - MAC Address")
        print("      - Make/Vendor (falls back to OS and banner inference)")
        print("      - Device classification accuracy is reduced")
        print("    For the most complete inventory, scan from a host ON the target network.\n")

    # Generate default output name
    if args.output:
        base_name = args.output
    else:
        safe_target = args.target.replace("/", "_").replace(".", "-")
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        base_name = f"inventory_{safe_target}_{timestamp}"

    output_dir = Path(".")
    md_path = output_dir / f"{base_name}.md"
    csv_path = output_dir / f"{base_name}.csv"
    pdf_path = output_dir / f"{base_name}.pdf"

    # Capture scan start time before the scan runs
    scan_start_time = datetime.now()

    # Run the scan
    nm = run_nmap_scan(args.target)

    # Parse results
    devices, scan_info = parse_scan_results(nm, args.target, scan_start_time)
    scan_info["scan_local"] = scan_local

    if not devices:
        print("[!] No live hosts found on the network.")
        print("    Make sure you have the correct network and sufficient privileges.")
        sys.exit(0)

    print(f"[+] Found {len(devices)} live host(s)\n")

    # Generate reports
    generate_markdown(devices, scan_info, md_path)
    generate_csv(devices, csv_path)
    generate_pdf(devices, scan_info, pdf_path)

    print(f"\n[*] Scan complete. Reports generated:")
    print(f"    Markdown: {md_path}")
    print(f"    CSV:      {csv_path}")
    print(f"    PDF:      {pdf_path}")


if __name__ == "__main__":
    main()
