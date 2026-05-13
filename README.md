# ARP Spoof Detector

A Python tool that detects ARP spoofing (Man-in-the-Middle) attacks on your local network by identifying duplicate MAC addresses associated with multiple IPs.

## 🚨 What is ARP Spoofing?

ARP (Address Resolution Protocol) spoofing is an attack where a malicious device sends fake ARP messages onto a network, linking their MAC address to a legitimate IP address (like the default gateway). This allows the attacker to intercept, modify, or block traffic meant for that IP.

**What this tool does:** Scans your network and alerts you if the same MAC address claims to have multiple IPs — a classic sign of an ARP spoofing attack.

---

## 🧠 How It Works

1. Sends ARP requests to all devices on your local network (`192.168.1.0/24` by default)
2. Collects responses (IP → MAC address mappings)
3. Checks for duplicate MAC addresses
4. Reports any MAC address that appears with multiple IPs
