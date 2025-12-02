"""
FastAPI Backend for Automated Penetration Testing Tool
Provides REST API and WebSocket endpoints for scanning operations
"""

from fastapi import FastAPI, WebSocket, BackgroundTasks, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from typing import Dict, List
import uuid
from datetime import datetime
from utils.logger import logger
from utils.scanner import Scanner

# Initialize FastAPI app
app = FastAPI(
    title="CyberScan API",
    description="Automated Reconnaissance and Security Scanning Tool",
    version="1.0.0"
)

# CORS Configuration
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # In production, specify exact frontend URL
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# In-memory storage (in production, use Redis or database)
scan_results: Dict[str, List] = {}
active_scans: Dict[str, Dict] = {}


@app.get("/")
async def root():
    """Health check endpoint"""
    return {
        "status": "online",
        "service": "CyberScan API",
        "version": "1.0.0",
        "timestamp": datetime.now().isoformat()
    }


@app.websocket("/ws/logs")
async def websocket_endpoint(websocket: WebSocket):
    """WebSocket endpoint for real-time log streaming"""
    await logger.connect(websocket)
    try:
        while True:
            # Keep connection alive and receive heartbeat
            await websocket.receive_text()
    except Exception:
        logger.disconnect(websocket)


@app.post("/scan/start")
async def start_scan(target: str, background_tasks: BackgroundTasks):
    """
    Start a new security scan
    
    Args:
        target: URL or IP address to scan
        
    Returns:
        Scan ID and status
    """
    if not target or len(target.strip()) == 0:
        raise HTTPException(status_code=400, detail="Target cannot be empty")
    
    scan_id = str(uuid.uuid4())
    active_scans[scan_id] = {
        "status": "running",
        "target": target,
        "started_at": datetime.now().isoformat()
    }
    
    await logger.log(f"Starting scan for target: {target}", "INFO")
    
    # Run scan in background
    background_tasks.add_task(run_scan, scan_id, target)
    
    return {
        "scan_id": scan_id,
        "status": "started",
        "target": target,
        "message": "Scan initiated successfully"
    }


@app.get("/scan/status/{scan_id}")
async def get_scan_status(scan_id: str):
    """Get the current status of a scan"""
    scan_info = active_scans.get(scan_id)
    
    if not scan_info:
        raise HTTPException(status_code=404, detail="Scan not found")
    
    return scan_info


@app.get("/results/{scan_id}")
async def get_results(scan_id: str):
    """Get scan results by scan ID"""
    if scan_id not in active_scans:
        raise HTTPException(status_code=404, detail="Scan not found")
    
    results = scan_results.get(scan_id, [])
    
    return {
        "scan_id": scan_id,
        "results": results,
        "count": len(results),
        "status": active_scans[scan_id].get("status")
    }


@app.get("/scans")
async def list_scans():
    """List all scans"""
    return {
        "scans": [
            {
                "scan_id": scan_id,
                **scan_info
            }
            for scan_id, scan_info in active_scans.items()
        ],
        "total": len(active_scans)
    }


@app.delete("/scan/{scan_id}")
async def delete_scan(scan_id: str):
    """Delete a scan and its results"""
    if scan_id not in active_scans:
        raise HTTPException(status_code=404, detail="Scan not found")
    
    # Remove from both dictionaries
    active_scans.pop(scan_id, None)
    scan_results.pop(scan_id, None)
    
    return {"message": "Scan deleted successfully"}


async def run_scan(scan_id: str, target: str):
    """
    Execute the scanning process
    
    Args:
        scan_id: Unique identifier for the scan
        target: Target URL or IP to scan
    """
    try:
        scanner = Scanner(target)
        results = await scanner.run()
        
        # Store results
        scan_results[scan_id] = results
        
        # Update scan status
        active_scans[scan_id].update({
            "status": "completed",
            "results_count": len(results),
            "completed_at": datetime.now().isoformat()
        })
        
        await logger.log(
            f"Scan completed successfully. Found {len(results)} results.",
            "SUCCESS"
        )
        
    except Exception as e:
        # Handle scan failure
        active_scans[scan_id].update({
            "status": "failed",
            "error": str(e),
            "failed_at": datetime.now().isoformat()
        })
        
        await logger.log(f"Scan failed: {str(e)}", "ERROR")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
