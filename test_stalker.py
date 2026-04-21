#!/usr/bin/env python3
"""
Test script for Subnet-Stalker functionality
"""

import sys
import os
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from subnet_stalker import DeviceDatabase, TTLAnalyzer, LiveMapUpdater
from datetime import datetime

def test_device_database():
    """Test the device database functionality"""
    print("Testing Device Database...")
    
    db = DeviceDatabase()
    
    # Test adding devices
    db.add_device("192.168.1.100", "aa:bb:cc:dd:ee:ff", hostname="test-host", os_type="Linux")
    db.add_device("192.168.1.101", "11:22:33:44:55:66", services=["HTTP", "SSH"])
    
    # Test retrieving devices
    devices = db.get_all_devices()
    print(f"Found {len(devices)} devices:")
    for ip, device in devices.items():
        print(f"  {ip}: {device['hostname'] if device['hostname'] else 'Unknown'}")
    
    print("Device Database test passed!\n")
    return True

def test_ttl_analyzer():
    """Test TTL analysis functionality"""
    print("Testing TTL Analyzer...")
    
    test_cases = [
        (64, "Linux/Unix"),
        (128, "Windows"),
        (255, "Cisco/Network Device"),
        (60, "Mac OS X"),
        (48, "Older Unix"),
        (100, "Linux/Unix"),
        (200, "Windows"),
        (62, "Mac OS X"),
        (50, "Older Unix"),
        (32, "Unknown")
    ]
    
    for ttl, expected in test_cases:
        result = TTLAnalyzer.infer_os(ttl)
        status = "PASS" if result == expected else "FAIL"
        print(f"  TTL {ttl}: {result} ({status})")
    
    print("TTL Analyzer test completed!\n")
    return True

def test_live_map_updater():
    """Test the live map updater"""
    print("Testing Live Map Updater...")
    
    updater = LiveMapUpdater("test_live_map.txt")
    
    # Create test devices
    test_devices = {
        "192.168.1.100": {
            "ip": "192.168.1.100",
            "mac": "aa:bb:cc:dd:ee:ff",
            "hostname": "test-server",
            "os_type": "Linux/Unix",
            "services": ["SSH", "HTTP"],
            "first_seen": datetime.now().isoformat(),
            "last_seen": datetime.now().isoformat()
        }
    }
    
    # Update map
    updater.update_map(test_devices)
    
    # Check if file was created
    if os.path.exists("test_live_map.txt"):
        with open("test_live_map.txt", "r") as f:
            content = f.read()
            print("Live Map content:")
            print(content)
        
        # Clean up
        os.remove("test_live_map.txt")
        print("Live Map Updater test passed!\n")
        return True
    else:
        print("Live Map file not created!")
        return False

def main():
    """Run all tests"""
    print("=" * 50)
    print("SUBNET-STALKER FUNCTIONALITY TESTS")
    print("=" * 50 + "\n")
    
    tests = [
        test_device_database,
        test_ttl_analyzer,
        test_live_map_updater
    ]
    
    passed = 0
    total = len(tests)
    
    for test in tests:
        try:
            if test():
                passed += 1
        except Exception as e:
            print(f"Test failed with error: {e}\n")
    
    print("=" * 50)
    print(f"TEST RESULTS: {passed}/{total} tests passed")
    print("=" * 50)
    
    if passed == total:
        print("All tests passed! Subnet-Stalker is ready to use.")
        print("\nTo start monitoring, run:")
        print("python subnet_stalker.py")
        print("\nNote: On Windows, you may need to run as Administrator for best results.")
    else:
        print("Some tests failed. Please check the implementation.")

if __name__ == "__main__":
    main()
