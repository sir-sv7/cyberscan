"""
Base Module Class
All scanning modules must inherit from this class
"""

from abc import ABC, abstractmethod
from typing import Dict, Any


class BaseModule(ABC):
    """Abstract base class for all scanning modules"""
    
    def __init__(self, target: str):
        """
        Initialize module with target
        
        Args:
            target: URL or IP address to scan
        """
        self.target = target

    @abstractmethod
    async def run(self) -> Dict[str, Any]:
        """
        Execute the module's scanning logic
        
        Returns:
            Dictionary with standardized result format:
            {
                "name": "Module Name",
                "severity": "High/Medium/Low/Info",
                "description": "Description of the finding",
                "evidence": "Evidence or details",
                "endpoint": "Affected endpoint or URL"
            }
        """
        pass

    def extract_domain(self, url: str) -> str:
        """
        Extract clean domain/IP from URL
        
        Args:
            url: Full URL or IP
            
        Returns:
            Clean domain or IP
        """
        domain = url.replace("http://", "").replace("https://", "")
        domain = domain.split("/")[0].split(":")[0]
        return domain
