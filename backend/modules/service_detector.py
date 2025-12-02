"""
Service Detection Module
Identifies services running on open ports
"""

import asyncio
import socket
from typing import Dict, Any, List
from modules.base import BaseModule


class ServiceDetector(BaseModule):
    """Service detection and banner grabbing"""
    
    # Service mapping
    SERVICES = {
        21: "FTP",
        22: "SSH",
        23: "Telnet",
        25: "SMTP",
        53: "DNS",
        80: "HTTP",
        110: "POP3",
        143: "IMAP",
        443: "HTTPS",
        445: "SMB",
        3306: "MySQL",
        3389: "RDP",
        5432: "PostgreSQL",
        5900: "VNC",
        8080: "HTTP-Alt"
    }
    
    async def run(self) -> Dict[str, Any]:
        """Detect services on common ports"""
        services = []
        
        target_ip = self._get_ip()
        if not target_ip:
            return {
                "name": "Service Detection",
                "severity": "Info",
                "description": "Could not resolve hostname",
                "evidence": "DNS resolution failed",
                "endpoint": self.target
            }

        # Quick scan of service ports
        tasks = [
            self._check_service(target_ip, port, service) 
            for port, service in self.SERVICES.items()
        ]
        results = await asyncio.gather(*tasks)
        
        # Collect detected services
        services = [result for result in results if result]

        severity = "Medium" if len(services) > 3 else "Info"
        
        return {
            "name": "Service Detection",
            "severity": severity,
            "description": f"Detected {len(services)} running services",
            "evidence": ", ".join(services) if services else "No common services detected",
            "endpoint": self.target
        }

    def _get_ip(self) -> str:
        """Resolve target to IP"""
        try:
            hostname = self.extract_domain(self.target)
            return socket.gethostbyname(hostname)
        except:
            return None

    async def _check_service(self, ip: str, port: int, service_name: str) -> str:
        """Check if service is running on port"""
        try:
            conn = asyncio.open_connection(ip, port)
            reader, writer = await asyncio.wait_for(conn, timeout=1.0)
            writer.close()
            await writer.wait_closed()
            return f"{service_name} ({port})"
        except:
            return None
