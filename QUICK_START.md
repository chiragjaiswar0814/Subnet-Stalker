# Subnet-Stalker Quick Start Guide

## Immediate Setup

1. **Install Dependencies**
```bash
pip install -r requirements.txt
```

2. **Test Installation**
```bash
python test_stalker.py
```

3. **List Network Interfaces**
```bash
python subnet_stalker.py -l
```

4. **Start Passive Discovery**
```bash
# Windows (run as Administrator)
python subnet_stalker.py

# Linux/macOS (run with sudo)
sudo python subnet_stalker.py
```

## What Happens

- Tool puts network interface in promiscuous mode
- Listens for ARP, DHCP, and mDNS traffic
- Creates `live_map.txt` with discovered devices
- Shows real-time discoveries in console

## Live Map File

The `live_map.txt` file updates automatically when new devices are discovered:
- IP addresses and MAC addresses
- Hostnames (when available)
- OS types (inferred from TTL)
- First/last seen timestamps

## Stop Monitoring

Press `Ctrl+C` to stop the tool safely.

## Important Notes

- **Completely Passive**: No packets sent to targets
- **Requires Admin Rights**: For promiscuous mode
- **Windows Warning**: "No libpcap provider" is expected and normal
- **Real-time Updates**: Map file updates as devices are discovered
