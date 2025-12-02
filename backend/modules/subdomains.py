"""
Subdomain Enumeration Module
Discovers subdomains using crt.sh SSL certificate database
"""

import httpx
from typing import Dict, Any, List, Set
from modules.base import BaseModule


class SubdomainScanner(BaseModule):
    """Subdomain enumeration using crt.sh"""
    
    async def run(self) -> Dict[str, Any]:
        """Enumerate subdomains using crt.sh SSL certificate transparency logs"""
        
        domain = self.extract_domain(self.target)
        
        try:
            # Query crt.sh for SSL certificates
            url = f"https://crt.sh/?q=%25.{domain}&output=json"
            
            async with httpx.AsyncClient(timeout=10.0, follow_redirects=True) as client:
                response = await client.get(url)
                
                if response.status_code != 200:
                    return self._no_results_response(domain, "crt.sh query failed")
                
                data = response.json()
                
                # Extract unique subdomains
                subdomains: Set[str] = set()
                for item in data:
                    name_value = item.get("name_value", "")
                    # Split by newline (some certificates have multiple domains)
                    for subdomain in name_value.split('\n'):
                        subdomain = subdomain.strip().lower()
                        # Remove wildcards and validate
                        if subdomain.startswith('*.'):
                            subdomain = subdomain[2:]
                        # Only add if it's for our domain
                        if subdomain.endswith(domain) and subdomain != domain:
                            subdomains.add(subdomain)
                
                # Convert to sorted list
                subdomain_list = sorted(list(subdomains))
                
                if subdomain_list:
                    # Show first 5, store all
                    display_count = min(5, len(subdomain_list))
                    display_subs = subdomain_list[:display_count]
                    remaining = len(subdomain_list) - display_count
                    
                    evidence = ", ".join(display_subs)
                    if remaining > 0:
                        evidence += f" (+{remaining} more)"
                    
                    return {
                        "name": "Subdomain Enumeration",
                        "severity": "Info",
                        "description": f"Found {len(subdomain_list)} subdomains via SSL certificates",
                        "evidence": evidence,
                        "endpoint": self.target,
                        "full_list": subdomain_list
                    }
                else:
                    return self._no_results_response(domain, "No subdomains found in SSL certificates")
                    
        except httpx.TimeoutException:
            return self._no_results_response(domain, "Request timeout")
        except Exception as e:
            return self._no_results_response(domain, f"Error: {str(e)}")
    
    def _no_results_response(self, domain: str, reason: str) -> Dict[str, Any]:
        """Return a standard no-results response"""
        return {
            "name": "Subdomain Enumeration",
            "severity": "Info",
            "description": "No subdomains discovered",
            "evidence": reason,
            "endpoint": self.target
        }
