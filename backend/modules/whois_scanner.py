"""
WHOIS Information Module
Extracts basic domain information
"""

from typing import Dict, Any
from modules.base import BaseModule


class WhoisScanner(BaseModule):
    """Basic WHOIS information scanner"""
    
    async def run(self) -> Dict[str, Any]:
        """Extract basic domain information"""
        try:
            domain = self.extract_domain(self.target)
            info = []
            
            # Determine if IP or domain
            if self._is_ip(domain):
                info.append(f"Type: IP Address")
                info.append(f"Address: {domain}")
                
                # Determine IP class
                first_octet = int(domain.split('.')[0])
                if first_octet < 128:
                    info.append("Class: A (Public)")
                elif first_octet < 192:
                    info.append("Class: B")
                elif first_octet < 224:
                    info.append("Class: C")
                
                # Check for private IP
                if self._is_private_ip(domain):
                    info.append("Private IP Range")
                    
            else:
                # Domain analysis
                parts = domain.split(".")
                if len(parts) >= 2:
                    info.append(f"Type: Domain Name")
                    info.append(f"Domain: {domain}")
                    info.append(f"TLD: .{parts[-1]}")
                    info.append(f"Second-level: {parts[-2]}")
                    
                    # Check subdomain
                    if len(parts) > 2:
                        info.append(f"Subdomain: {'.'.join(parts[:-2])}")
            
            return {
                "name": "WHOIS Information",
                "severity": "Info",
                "description": "Basic domain/IP information extracted",
                "evidence": " | ".join(info) if info else "Limited information available",
                "endpoint": self.target
            }
            
        except Exception as e:
            return {
                "name": "WHOIS Information",
                "severity": "Info",
                "description": "Could not extract WHOIS data",
                "evidence": str(e),
                "endpoint": self.target
            }
    
    def _is_ip(self, address: str) -> bool:
        """Check if address is an IP"""
        parts = address.split('.')
        if len(parts) != 4:
            return False
        try:
            return all(0 <= int(part) <= 255 for part in parts)
        except ValueError:
            return False
    
    def _is_private_ip(self, ip: str) -> bool:
        """Check if IP is in private range"""
        parts = ip.split('.')
        if len(parts) != 4:
            return False
        
        first = int(parts[0])
        second = int(parts[1])
        
        # Check private ranges
        if first == 10:
            return True
        if first == 172 and 16 <= second <= 31:
            return True
        if first == 192 and second == 168:
            return True
        if first == 127:  # Loopback
            return True
            
        return False
