"""
DNS Lookup Module
Performs DNS resolution and reverse DNS lookup
"""

import socket
from typing import Dict, Any
from modules.base import BaseModule


class DNSLookup(BaseModule):
    """DNS resolution and reverse lookup scanner"""
    
    async def run(self) -> Dict[str, Any]:
        """Perform DNS lookup on target"""
        try:
            domain = self.extract_domain(self.target)
            
            # Forward DNS lookup
            ip_address = socket.gethostbyname(domain)
            
            # Reverse DNS lookup
            try:
                hostname = socket.gethostbyaddr(ip_address)[0]
            except (socket.herror, socket.gaierror):
                hostname = "N/A"
            
            # Get all IP addresses
            try:
                all_ips = socket.gethostbyname_ex(domain)[2]
                ip_list = ", ".join(all_ips) if len(all_ips) > 1 else ip_address
            except:
                ip_list = ip_address
            
            return {
                "name": "DNS Lookup",
                "severity": "Info",
                "description": f"DNS resolution successful for {domain}",
                "evidence": f"IP: {ip_list} | Reverse DNS: {hostname}",
                "endpoint": self.target
            }
            
        except socket.gaierror:
            return {
                "name": "DNS Lookup",
                "severity": "Low",
                "description": "DNS resolution failed - domain may not exist",
                "evidence": "Unable to resolve hostname",
                "endpoint": self.target
            }
        except Exception as e:
            return {
                "name": "DNS Lookup",
                "severity": "Low",
                "description": "DNS lookup error",
                "evidence": str(e),
                "endpoint": self.target
            }
