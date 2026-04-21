# Subnet-Stalker: Passive Network Discovery Tool

A stealth reconnaissance tool that identifies devices by **listening** rather than scanning. This tool operates completely passively, putting your network interface in promiscuous mode to capture and analyze network traffic without ever "touching" target devices.

## Features

- **Passive Discovery**: No active scanning - only listens to existing network traffic
- **Multiple Protocol Support**: Captures ARP requests, DHCP Discover packets, and mDNS traffic
- **OS Fingerprinting**: Infers operating systems from TTL values
- **Live Mapping**: Real-time text file updates when new devices are discovered
- **Device Database**: Maintains a local database of discovered devices with timestamps

## How It Works

### Promiscuous Mode
The tool puts your network interface in promiscuous mode to capture all network traffic on the local network segment, not just traffic destined for your machine.

### Traffic Analysis
- **ARP Requests**: When devices try to resolve IP addresses to MAC addresses
- **DHCP Discover**: When devices request IP addresses from DHCP servers
- **mDNS Traffic**: Multicast DNS used for local service discovery

### OS Inference
Different operating systems use different default TTL (Time To Live) values:
- Linux/Unix: TTL 64-128
- Windows: TTL 128-255
- Cisco/Network Devices: TTL 255
- Mac OS X: TTL 60-64

## Installation

1. Clone or download the project
2. Install dependencies:
```bash
pip install -r requirements.txt
```

## Usage

### Basic Usage
```bash
python subnet_stalker.py
```

### Specify Network Interface
```bash
python subnet_stalker.py -i eth0
```

### List Available Interfaces
```bash
python subnet_stalker.py -l
```

## Requirements

### Administrative Privileges
This tool requires administrative/root privileges to:
- Put network interface in promiscuous mode
- Capture raw network packets

**Windows**: Run as Administrator
**Linux/macOS**: Run with `sudo`

### Dependencies
- `scapy` - Packet manipulation library
- `netifaces` - Network interface discovery
- `python-dateutil` - Date/time utilities

## Output

### Console Output
Real-time discovery messages showing:
- Protocol type (ARP, DHCP, mDNS)
- Discovered IP and MAC addresses
- Hostnames (when available)
- OS types (when inferred)

### Live Map File
A `live_map.txt` file is created and updated in real-time with:
- All discovered devices
- Device details (IP, MAC, hostname, OS, services)
- First and last seen timestamps
- Formatted for easy reading

## Example Output

### Console
```
Starting Subnet-Stalker on interface: eth0
Listening for ARP, DHCP, and mDNS traffic...
Press Ctrl+C to stop
--------------------------------------------------
[ARP] Discovered: 192.168.1.100 (aa:bb:cc:dd:ee:ff)
[DHCP] Discovered: 192.168.1.101 (11:22:33:44:55:66) - Hostname: laptop-john
[mDNS] Discovered: 192.168.1.102 (77:88:99:aa:bb:cc) - Hostname: iphone-sarah - OS: Mac OS X
```

### Live Map (live_map.txt)
```
==================================================
SUBNET-STALKER LIVE NETWORK MAP
Updated: 2024-01-15 14:30:25
==================================================

IP: 192.168.1.100
MAC: aa:bb:cc:dd:ee:ff
OS Type: Linux/Unix
First Seen: 2024-01-15 14:30:15
Last Seen: 2024-01-15 14:30:15
------------------------------
IP: 192.168.1.101
MAC: 11:22:33:44:55:66
Hostname: laptop-john
OS Type: Windows
First Seen: 2024-01-15 14:30:20
Last Seen: 2024-01-15 14:30:20
------------------------------
```

## Security Considerations

### Ethical Use
- Only use on networks you own or have explicit permission to monitor
- Respect privacy and comply with local laws
- This tool is for educational and legitimate security testing purposes

### Network Impact
- Completely passive - no packets are sent to target devices
- Minimal CPU and memory usage
- No network disruption or performance impact

## Troubleshooting

### "No network interface found"
- Check available interfaces with `-l` flag
- Ensure network interface is active
- Try specifying interface manually with `-i`

### "Permission denied"
- Run with administrative/root privileges
- On Windows: Right-click "Run as Administrator"
- On Linux/macOS: Use `sudo python subnet_stalker.py`

### No devices discovered
- Ensure there's network activity on the segment
- Check if you're on the correct network/VLAN
- Some switches may limit promiscuous mode effectiveness

## Advanced Usage

### Custom Interface Selection
```bash
# List interfaces first
python subnet_stalker.py -l

# Use specific interface
python subnet_stalker.py -i wlan0
```

### Integration with Other Tools
The live map file can be monitored by other tools:
```bash
# Watch for updates
tail -f live_map.txt

# Parse with scripts
grep "IP:" live_map.txt | cut -d' ' -f2
```

## Technical Details

### Packet Filters
The tool uses BPF filters to capture only relevant traffic:
- ARP packets (port 0x0806)
- DHCP packets (UDP ports 67/68)
- mDNS packets (UDP port 5353)

### Thread Safety
- Device database uses threading locks for concurrent access
- Live map updates are atomic to prevent corruption
- Safe for long-running monitoring sessions

## License

This project is provided for educational and legitimate security testing purposes. Users are responsible for ensuring compliance with applicable laws and regulations.

## Contributing

Feel free to submit issues and enhancement requests. Key areas for improvement:
- Additional protocol support (LLMNR, NetBIOS, etc.)
- Web-based live map interface
- Export formats (JSON, CSV)
- Alerting and notifications
