"""
Scanner Orchestrator
Manages and executes all scanning modules
"""

import asyncio
from typing import List, Dict, Any, Set
from modules.base import BaseModule
from utils.logger import logger

# Import all scanning modules
from modules.dns_lookup import DNSLookup
from modules.whois_scanner import WhoisScanner
from modules.subdomains import SubdomainScanner
from modules.port_scanner import PortScanner
from modules.service_detector import ServiceDetector
from modules.waf_detector import WAFDetector
from modules.tech import TechFingerprinter


class Scanner:
    """
    Main scanner orchestrator that coordinates all scanning modules
    """
    
    def __init__(self, target: str):
        """
        Initialize scanner with target
        
        Args:
            target: URL or IP address to scan
        """
        self.target = target
        self.modules: List[BaseModule] = []
        self.results: List[Dict[str, Any]] = []
        self.seen_modules: Set[str] = set()

    def load_modules(self):
        """Load and initialize all scanning modules in optimal order"""
        
        # Order matters: DNS first, then other modules
        self.modules = [
            DNSLookup(self.target),
            WhoisScanner(self.target),
            SubdomainScanner(self.target),
            PortScanner(self.target),
            ServiceDetector(self.target),
            WAFDetector(self.target),
            TechFingerprinter(self.target)
        ]

    async def run(self) -> List[Dict[str, Any]]:
        """
        Execute all scanning modules
        
        Returns:
            List of scan results from all modules
        """
        await logger.log(f"Initializing scan for {self.target}", "INFO")
        
        self.load_modules()
        
        if not self.modules:
            await logger.log("No modules loaded", "WARNING")
            return self.results

        await logger.log(f"Loaded {len(self.modules)} scanning modules", "INFO")
        
        # Run modules sequentially to prevent duplicates
        for module in self.modules:
            await self.run_module(module)
        
        await logger.log(f"Scan completed. Total findings: {len(self.results)}", "SUCCESS")
        
        return self.results

    async def run_module(self, module: BaseModule):
        """
        Execute a single scanning module with error handling
        
        Args:
            module: Module instance to execute
        """
        module_name = module.__class__.__name__
        
        # Check if module already ran
        if module_name in self.seen_modules:
            await logger.log(f"{module_name} already executed, skipping", "WARNING")
            return
        
        try:
            await logger.log(f"Starting {module_name}...", "INFO")
            
            # Mark module as seen
            self.seen_modules.add(module_name)
            
            # Run the module
            result = await module.run()
            
            # Validate result
            if result and isinstance(result, dict):
                self.results.append(result)
                await logger.send_result(result)
                await logger.log(f"{module_name} completed", "SUCCESS")
            else:
                await logger.log(f"{module_name} returned invalid result", "WARNING")
                
        except asyncio.TimeoutError:
            await logger.log(f"{module_name} timed out", "WARNING")
        except Exception as e:
            await logger.log(f"Error in {module_name}: {str(e)}", "ERROR")
