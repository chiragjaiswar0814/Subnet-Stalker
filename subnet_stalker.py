#!/usr/bin/env python3
"""
Subnet-Stalker: Passive Network Discovery Tool
A stealth reconnaissance tool that identifies devices by listening rather than scanning.
"""

import scapy.all as scapy
import netifaces
import json
import time
import threading
from datetime import datetime
from collections import defaultdict
import argparse
import sys
import os

class DeviceDatabase:
    """Local database for discovered devices"""
    
    def __init__(self):
        self.devices = {}
        self.lock = threading.Lock()
    
    def add_device(self, ip, mac, hostname=None, os_type=None, services=None):
        with self.lock:
            if ip not in self.devices:
                self.devices[ip] = {
                    'ip': ip,
                    'mac': mac,
                    'hostname': hostname,
                    'os_type': os_type,
                    'services': services or [],
                    'first_seen': datetime.now().isoformat(),
                    'last_seen': datetime.now().isoformat()
                }
            else:
                # Update existing device
                device = self.devices[ip]
                if hostname:
                    device['hostname'] = hostname
                if os_type:
                    device['os_type'] = os_type
                if services:
                    device['services'].extend(s for s in services if s not in device['services'])
                device['last_seen'] = datetime.now().isoformat()
    
    def get_all_devices(self):
        with self.lock:
            return self.devices.copy()

class TTLAnalyzer:
    """OS type inference from TTL values"""
    
    @staticmethod
    def infer_os(ttl):
        """Infer OS type from TTL value"""
        if ttl == 255:
            return "Cisco/Network Device"
        elif ttl == 128:
            return "Windows"
        elif ttl == 64:
            return "Linux/Unix"
        elif ttl == 60:
            return "Mac OS X"
        elif ttl == 48:
            return "Older Unix"
        elif ttl > 128 and ttl < 255:
            return "Windows"
        elif ttl > 60 and ttl < 64:
            return "Mac OS X"
        elif ttl > 48 and ttl < 64:
            return "Older Unix"
        elif ttl > 64 and ttl < 128:
            return "Linux/Unix"
        else:
            return "Unknown"

class LiveMapUpdater:
    """Live Map text file updater"""
    
    def __init__(self, filename="live_map.txt"):
        self.filename = filename
        self.lock = threading.Lock()
    
    def update_map(self, devices):
        with self.lock:
            with open(self.filename, 'w') as f:
                f.write("=" * 50 + "\n")
                f.write("SUBNET-STALKER LIVE NETWORK MAP\n")
                f.write(f"Updated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                f.write("=" * 50 + "\n\n")
                
                if not devices:
                    f.write("No devices discovered yet...\n")
                    return
                
                for ip, device in devices.items():
                    f.write(f"IP: {device['ip']}\n")
                    f.write(f"MAC: {device['mac']}\n")
                    if device['hostname']:
                        f.write(f"Hostname: {device['hostname']}\n")
                    if device['os_type']:
                        f.write(f"OS Type: {device['os_type']}\n")
                    if device['services']:
                        f.write(f"Services: {', '.join(device['services'])}\n")
                    f.write(f"First Seen: {device['first_seen']}\n")
                    f.write(f"Last Seen: {device['last_seen']}\n")
                    f.write("-" * 30 + "\n")

class SubnetStalker:
    """Main passive network discovery class"""
    
    def __init__(self, interface=None):
        self.interface = interface or self._get_default_interface()
        self.device_db = DeviceDatabase()
        self.map_updater = LiveMapUpdater()
        self.running = False
        
    def _get_default_interface(self):
        """Get the default network interface"""
        try:
            gateways = netifaces.gateways()
            default_gateway = gateways.get('default', {}).get(netifaces.AF_INET)
            if default_gateway:
                return default_gateway[1]
        except:
            pass
        
        # Fallback to first available interface
        try:
            interfaces = netifaces.interfaces()
            for iface in interfaces:
                if iface != 'lo' and not iface.startswith('docker'):
                    return iface
        except:
            pass
        
        return None
    
    def _process_arp_packet(self, packet):
        """Process ARP request packets"""
        if packet.haslayer(scapy.ARP) and packet[scapy.ARP].op == 1:  # ARP Request
            src_ip = packet[scapy.ARP].psrc
            src_mac = packet[scapy.ARP].hwsrc
            
            self.device_db.add_device(src_ip, src_mac)
            self.map_updater.update_map(self.device_db.get_all_devices())
            
            print(f"[ARP] Discovered: {src_ip} ({src_mac})")
    
    def _process_dhcp_packet(self, packet):
        """Process DHCP Discover packets"""
        if packet.haslayer(scapy.DHCP) and packet.haslayer(scapy.BootP):
            dhcp_layer = packet[scapy.DHCP]
            bootp_layer = packet[scapy.BootP]
            
            client_ip = bootp_layer.yiaddr if bootp_layer.yiaddr else "Unknown"
            client_mac = bootp_layer.chaddr[:6].hex(':')
            
            # Extract hostname from DHCP options
            hostname = None
            for option in dhcp_layer.options:
                if isinstance(option, tuple) and option[0] == 'hostname':
                    hostname = option[1]
                    break
            
            self.device_db.add_device(client_ip, client_mac, hostname=hostname)
            self.map_updater.update_map(self.device_db.get_all_devices())
            
            print(f"[DHCP] Discovered: {client_ip} ({client_mac}) - Hostname: {hostname}")
    
    def _process_mdns_packet(self, packet):
        """Process mDNS traffic"""
        if packet.haslayer(scapy.UDP) and packet[scapy.UDP].dport == 5353:
            if packet.haslayer(scapy.DNS):
                dns_layer = packet[scapy.DNS]
                src_ip = packet[scapy.IP].src
                src_mac = packet[scapy.Ether].src if packet.haslayer(scapy.Ether) else "Unknown"
                
                hostname = None
                services = []
                
                # Extract hostname and services from mDNS records
                if dns_layer.qd:
                    for question in dns_layer.qd:
                        qname = question.qname.decode('utf-8').rstrip('.')
                        if '.local' in qname:
                            hostname = qname.replace('.local', '')
                
                if dns_layer.an:
                    for answer in dns_layer.an:
                        if hasattr(answer, 'type') and answer.type == 16:  # TXT record
                            services.append("mDNS Service")
                
                # Infer OS from TTL
                ttl = packet[scapy.IP].ttl if packet.haslayer(scapy.IP) else 64
                os_type = TTLAnalyzer.infer_os(ttl)
                
                self.device_db.add_device(src_ip, src_mac, hostname=hostname, 
                                        os_type=os_type, services=services)
                self.map_updater.update_map(self.device_db.get_all_devices())
                
                print(f"[mDNS] Discovered: {src_ip} ({src_mac}) - Hostname: {hostname} - OS: {os_type}")
    
    def _packet_handler(self, packet):
        """Main packet handler"""
        try:
            self._process_arp_packet(packet)
            self._process_dhcp_packet(packet)
            self._process_mdns_packet(packet)
        except Exception as e:
            print(f"Error processing packet: {e}")
    
    def start_sniffing(self):
        """Start passive network discovery"""
        if not self.interface:
            print("Error: No network interface found")
            return
        
        print(f"Starting Subnet-Stalker on interface: {self.interface}")
        print("Listening for ARP, DHCP, and mDNS traffic...")
        print("Press Ctrl+C to stop")
        print("-" * 50)
        
        self.running = True
        
        try:
            scapy.sniff(iface=self.interface, prn=self._packet_handler, 
                       store=False, stop_filter=lambda x: not self.running)
        except KeyboardInterrupt:
            print("\nStopping Subnet-Stalker...")
        except Exception as e:
            print(f"Error during sniffing: {e}")
        finally:
            self.running = False
    
    def stop_sniffing(self):
        """Stop the sniffing process"""
        self.running = False

def main():
    parser = argparse.ArgumentParser(description="Subnet-Stalker: Passive Network Discovery Tool")
    parser.add_argument("-i", "--interface", help="Network interface to use")
    parser.add_argument("-l", "--list-interfaces", action="store_true", 
                       help="List available network interfaces")
    
    args = parser.parse_args()
    
    if args.list_interfaces:
        print("Available network interfaces:")
        for iface in netifaces.interfaces():
            print(f"  - {iface}")
        return
    
    # Check if running with appropriate privileges
    if os.name != 'nt':  # Unix-like systems
        if os.geteuid() != 0:
            print("Warning: This tool may require root privileges for promiscuous mode")
    
    stalker = SubnetStalker(interface=args.interface)
    stalker.start_sniffing()

if __name__ == "__main__":
    main()
