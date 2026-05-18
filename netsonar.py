#!/usr/bin/env python3
import scapy.all as scapy
import sys

def print_banner():
    # The 'r' prefix marks this as a raw string, preventing backslash syntax warnings
    banner = r"""
============================================================
  _   _  _   _  ____   ___   _   _     _     ____  
 | \ | || | | |/ ___| / _ \ | \ | |   / \   |  _ \ 
 |  \| || | | |\___ \| | | ||  \| |  / _ \  | |_) |
 | |\  || |_| | ___) || |_| || |\  | / ___ \ |  _ < 
 |_| \_| \___/ |____/ \___/ |_| \_|/_/   \_\|_| \_\\
                                                    
          DEVELOPED BY: SUDAIS AHMAD DURANI
============================================================
    """
    print(banner)

def scan_network(ip_range):
    print(f"[*] Initializing NetSonar active mapping on target: {ip_range}")
    
    # Create an ARP Request packet to ask "Who has this IP?"
    arp_request = scapy.ARP(pdst=ip_range)
    
    # Create an Ethernet Broadcast packet to send it to everyone (ff:ff:ff:ff:ff:ff)
    broadcast = scapy.Ether(dst="ff:ff:ff:ff:ff:ff")
    
    # Combine them together into a single network layer packet
    combined_packet = broadcast / arp_request
    
    # Send the packet out and wait up to 2 seconds for responses
    print("[*] Launching sonar broadcast pulses...")
    answered_list = scapy.srp(combined_packet, timeout=2, verbose=False)[0]
    
    # Parse out the IP and MAC addresses from the responses
    devices = []
    for element in answered_list:
        device_info = {"ip": element[1].psrc, "mac": element[1].hwsrc}
        devices.append(device_info)
    
    return devices

def display_results(results):
    print("\n" + "="*55)
    print(f"{'IP Address':<24}{'MAC Address':<31}")
    print("="*55)
    for device in results:
        print(f"{device['ip']:<24}{device['mac']:<31}")
    print("="*55)
    print(f"[*] Sonar scan complete. Discovered {len(results)} active hosts.\n")

if __name__ == "__main__":
    # Display the custom header first
    print_banner()

    # Validate that an argument was passed
    if len(sys.argv) < 2:
        print("[-] Error: Missing target subnet.")
        print("Usage: sudo python3 netsonar.py <IP_Range/Subnet>")
        print("Example: sudo python3 netsonar.py 10.75.215.102/32")
        sys.exit(1)
        
    target_subnet = sys.argv[1]
    scan_data = scan_network(target_subnet)
    display_results(scan_data)
