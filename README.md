# NetSonar 📡

NetSonar is a tactical command-line interface (CLI) local network discovery engine written in Python. It directly crafts and injects raw Address Resolution Protocol (ARP) requests into active network interfaces via Scapy, tracking hardware layer responses to map online host machines while bypassing traditional OS firewalls that drop ICMP ping packets.

## 🛠️ Prerequisites & Installation
```bash
sudo apt update && sudo apt install python3-scapy -y
