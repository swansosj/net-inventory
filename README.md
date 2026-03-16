# net-inventory

A Python-based network inventory scanner that uses nmap to discover and catalog devices on a network.

## Protocols Scanned

- **ICMP** — Host discovery (ping)
- **SSH** — Port 22/tcp
- **HTTP** — Port 80/tcp
- **HTTPS** — Port 443/tcp
- **SNMP** — Port 161/udp

## Requirements

- Python 3.6+
- `python-nmap` Python library
- nmap installed on the system
- Root/sudo privileges (required for SYN scan, UDP scan, and OS detection)

### Setup

```bash
# Install nmap
sudo apt install nmap          # Ubuntu/Debian
sudo yum install nmap          # RHEL/CentOS
brew install nmap              # macOS

# Install Python dependency
pip install -r requirements.txt
```

## Testing

Run the pre-flight test to verify everything is set up correctly:

```bash
sudo python3 test_scan.py
```

This checks dependencies, runs unit tests on the classification logic, and performs a lightweight localhost-only scan to confirm nmap works.

## Usage

```bash
sudo python3 scan_network.py <network_cidr>
```

### Examples

```bash
# Scan a /24 network
sudo python3 scan_network.py 192.168.0.0/24

# Scan with custom output name
sudo python3 scan_network.py 10.0.0.0/24 -o datacenter_scan

# Scan a single host
sudo python3 scan_network.py 192.168.1.1/32
```

## Output

Two report files are generated in the current directory:

- **Markdown** (`inventory_<network>_<timestamp>.md`) — Human-readable report with summary tables and per-device details
- **CSV** (`inventory_<network>_<timestamp>.csv`) — Machine-readable inventory for import into spreadsheets or asset management tools

### Fields Captured

| Field | Description |
|-------|-------------|
| IP Address | Device IP |
| Hostname | DNS/reverse hostname if resolvable |
| Device Type | Inferred type (Server, Workstation, Network Device, etc.) |
| Make | Manufacturer (from MAC OUI or service banners) |
| Model | Model if detectable |
| OS | Operating system |
| OS Version | OS version/generation |
| MAC Address | Hardware address (when on same L2 segment) |
| Open Ports | Discovered open ports from scanned set |
| Services | Service names and versions |
