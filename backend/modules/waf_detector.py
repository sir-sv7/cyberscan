"""
WAF Detection Module
Identifies Web Application Firewalls
"""

import httpx
from typing import Dict, Any
from modules.base import BaseModule


class WAFDetector(BaseModule):
    """Web Application Firewall detection"""
    
    # WAF signatures in headers
    WAF_SIGNATURES = {
        "cloudflare": ["cf-ray", "cloudflare", "__cfduid"],
        "akamai": ["akamai", "akamaighost"],
        "incapsula": ["incap_ses", "visid_incap", "incapsula"],
        "sucuri": ["sucuri", "x-sucuri"],
        "wordfence": ["wordfence"],
        "aws-waf": ["x-amzn-requestid", "x-amz"],
        "barracuda": ["barra", "barracuda"],
        "f5-bigip": ["bigip", "f5", "x-cnection"],
        "fortiweb": ["fortigate", "fortiweb"],
        "imperva": ["imperva", "incapsula"],
        "modsecurity": ["mod_security", "modsec"]
    }
    
    async def run(self) -> Dict[str, Any]:
        """Detect WAF presence"""
        detected_wafs = []
        
        try:
            async with httpx.AsyncClient(
                verify=False, 
                follow_redirects=True,
                timeout=5.0
            ) as client:
                # Make request
                response = await client.get(self.target)
                headers_str = str(response.headers).lower()
                
                # Check for WAF signatures
                for waf_name, signatures in self.WAF_SIGNATURES.items():
                    for sig in signatures:
                        if sig.lower() in headers_str:
                            detected_wafs.append(waf_name.upper())
                            break
                
                # Check for common WAF behaviors
                if response.status_code == 403:
                    detected_wafs.append("GENERIC-WAF (403 Response)")
                
                # Check for rate limiting
                if response.status_code == 429:
                    detected_wafs.append("RATE-LIMITER")
                    
        except httpx.TimeoutException:
            return {
                "name": "WAF Detection",
                "severity": "Info",
                "description": "Request timeout - possible WAF blocking",
                "evidence": "Connection timed out",
                "endpoint": self.target
            }
        except Exception as e:
            return {
                "name": "WAF Detection",
                "severity": "Info",
                "description": "Could not detect WAF",
                "evidence": f"Error: {str(e)}",
                "endpoint": self.target
            }
        
        if detected_wafs:
            unique_wafs = list(set(detected_wafs))
            return {
                "name": "WAF Detection",
                "severity": "Medium",
                "description": "Web Application Firewall detected",
                "evidence": ", ".join(unique_wafs),
                "endpoint": self.target
            }
        else:
            return {
                "name": "WAF Detection",
                "severity": "Info",
                "description": "No WAF detected",
                "evidence": "Target appears to have no WAF protection",
                "endpoint": self.target
            }
