"""
Port Scanner Module
Scans common ports to identify open services
"""

import asyncio
import socket
from typing import Dict, Any
from modules.base import BaseModule


class PortScanner(BaseModule):
    """Fast port scanner for common ports"""
    
    # Common ports and their services
    COMMON_PORTS = {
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
        8080: "HTTP-Proxy",
        8443: "HTTPS-Alt"
    }
    
    async def run(self) -> Dict[str, Any]:
        """Scan common ports on target"""
        open_ports = []
        
        target_ip = self._get_ip()
        if not target_ip:
            return {
                "name": "Port Scanner",
                "severity": "Info",
                "description": "Could not resolve hostname",
                "evidence": "DNS resolution failed",
                "endpoint": self.target
            }

        # Scan ports concurrently
        tasks = [
            self._check_port(target_ip, port, service) 
            for port, service in self.COMMON_PORTS.items()
        ]
        results = await asyncio.gather(*tasks)
        
        # Collect open ports
        open_ports = [result for result in results if result]

        if open_ports:
            # Show first 5, indicate how many more
            display_ports = open_ports[:5]
            remaining = len(open_ports) - 5
            
            evidence = ", ".join(display_ports)
            if remaining > 0:
                evidence += f" (+{remaining} more)"
            
            severity = "Medium" if len(open_ports) > 5 else "Info"
            
            return {
                "name": "Port Scanner",
                "severity": severity,
                "description": f"Found {len(open_ports)} open ports",
                "evidence": evidence,
                "endpoint": self.target,
                "full_list": open_ports  # Store full list for frontend
            }
        else:
            return {
                "name": "Port Scanner",
                "severity": "Info",
                "description": "No common ports open",
                "evidence": "All scanned ports are closed or filtered",
                "endpoint": self.target
            }

    def _get_ip(self) -> str:
        """Resolve target to IP address"""
        try:
            hostname = self.extract_domain(self.target)
            return socket.gethostbyname(hostname)
        except:
            return None

    async def _check_port(self, ip: str, port: int, service: str) -> str:
        """
        Check if a specific port is open
        
        Returns:
            Service name with port if open, None otherwise
        """
        try:
            conn = asyncio.open_connection(ip, port)
            reader, writer = await asyncio.wait_for(conn, timeout=1.5)
            writer.close()
            await writer.wait_closed()
            return f"{service}:{port}"
        except:
            return None
