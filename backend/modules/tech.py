"""
Technology Fingerprinting Module
Identifies web technologies, CMS, frameworks, and servers
"""

import httpx
from typing import Dict, Any
from modules.base import BaseModule


class TechFingerprinter(BaseModule):
    """Technology stack fingerprinting"""
    
    async def run(self) -> Dict[str, Any]:
        """Identify technologies used by target"""
        techs = []
        
        try:
            async with httpx.AsyncClient(
                verify=False, 
                follow_redirects=True,
                timeout=5.0
            ) as client:
                response = await client.get(self.target)
                headers = response.headers
                body = response.text.lower()
                
                # Server detection
                server = headers.get("Server")
                if server:
                    techs.append(f"Server: {server}")
                
                # Powered-by header
                x_powered_by = headers.get("X-Powered-By")
                if x_powered_by:
                    techs.append(f"Powered-By: {x_powered_by}")
                
                # CMS Detection
                if "wp-content" in body or "wordpress" in body:
                    techs.append("CMS: WordPress")
                elif "joomla" in body:
                    techs.append("CMS: Joomla")
                elif "drupal" in body:
                    techs.append("CMS: Drupal")
                
                # Framework Detection
                if "react" in body or "_react" in body:
                    techs.append("Framework: React")
                if "angular" in body or "ng-" in body:
                    techs.append("Framework: Angular")
                if "vue" in body or "__vue" in body:
                    techs.append("Framework: Vue.js")
                if "next" in body or "_next" in body:
                    techs.append("Framework: Next.js")
                
                # Server-side tech
                if "php" in headers.get("X-Powered-By", "").lower():
                    techs.append("Language: PHP")
                if "asp.net" in headers.get("X-Powered-By", "").lower():
                    techs.append("Language: ASP.NET")
                
                # CDN Detection
                if "cloudflare" in str(headers).lower():
                    techs.append("CDN: Cloudflare")
                if "akamai" in str(headers).lower():
                    techs.append("CDN: Akamai")
                
                # Security headers
                if headers.get("Strict-Transport-Security"):
                    techs.append("Security: HSTS Enabled")
                if headers.get("Content-Security-Policy"):
                    techs.append("Security: CSP Enabled")
                    
        except httpx.TimeoutException:
            return {
                "name": "Tech Fingerprinting",
                "severity": "Info",
                "description": "Request timeout",
                "evidence": "Could not connect to target",
                "endpoint": self.target
            }
        except Exception as e:
            return {
                "name": "Tech Fingerprinting",
                "severity": "Info",
                "description": "Could not fingerprint technologies",
                "evidence": f"Error: {str(e)}",
                "endpoint": self.target
            }
            
        if not techs:
            techs.append("Unknown/Generic")

        return {
            "name": "Tech Fingerprinting",
            "severity": "Info",
            "description": f"Identified {len(techs)} technologies",
            "evidence": " | ".join(techs),
            "endpoint": self.target
        }
