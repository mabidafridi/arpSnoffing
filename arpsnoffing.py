from scapy.all import ARP, Ether, srp
import time

class ARPSpoofDetector:
    def __init__(self, interface="eth0"):
        self.interface = interface
        self.ip_mac_mapping = {}
        
    def get_arp_table(self):
        """Get current ARP table"""
        arp_request = ARP(pdst="192.168.1.0/24")  # Adjust to your network
        broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
        packet = broadcast / arp_request
        
        answered = srp(packet, timeout=2, verbose=0)[0]
        
        current_mapping = {}
        for sent, received in answered:
            current_mapping[received.psrc] = received.hwsrc
        
        return current_mapping
    
    def detect_arp_spoofing(self):
        """Detect ARP spoofing attacks"""
        current_mapping = self.get_arp_table()
        
        # Check for duplicate MAC addresses (sign of ARP spoofing)
        mac_to_ips = {}
        spoofing_detected = []
        
        for ip, mac in current_mapping.items():
            if mac in mac_to_ips:
                spoofing_detected.append({
                    'mac': mac,
                    'ips': mac_to_ips[mac] + [ip],
                    'type': 'Duplicate MAC detected - Possible ARP spoofing'
                })
            else:
                mac_to_ips[mac] = [ip]
        
        return spoofing_detected