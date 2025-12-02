"""
WebSocket Logger Utility
Manages WebSocket connections and broadcasts logs/results to connected clients
"""

from typing import List
from fastapi import WebSocket
import logging

# Configure Python logging
logging.basicConfig(level=logging.INFO)
logger_instance = logging.getLogger(__name__)


class Logger:
    """Manages WebSocket connections and message broadcasting"""
    
    def __init__(self):
        self.active_connections: List[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        """Accept and register a new WebSocket connection"""
        await websocket.accept()
        self.active_connections.append(websocket)
        logger_instance.info(f"New WebSocket connection. Total: {len(self.active_connections)}")

    def disconnect(self, websocket: WebSocket):
        """Remove a WebSocket connection"""
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)
            logger_instance.info(f"WebSocket disconnected. Total: {len(self.active_connections)}")

    async def log(self, message: str, level: str = "INFO"):
        """
        Broadcast a log message to all connected clients
        
        Args:
            message: Log message content
            level: Log level (INFO, SUCCESS, WARNING, ERROR)
        """
        data = {
            "type": "log",
            "message": message,
            "level": level
        }
        
        # Also log to console
        logger_instance.info(f"[{level}] {message}")
        
        await self._broadcast(data)

    async def send_result(self, result: dict):
        """
        Send a scan result to all connected clients
        
        Args:
            result: Scan result dictionary
        """
        data = {
            "type": "result",
            "data": result
        }
        
        await self._broadcast(data)

    async def _broadcast(self, data: dict):
        """
        Internal method to broadcast data to all connections
        Handles disconnected clients gracefully
        """
        disconnected = []
        
        for connection in self.active_connections:
            try:
                await connection.send_json(data)
            except Exception as e:
                logger_instance.warning(f"Failed to send to client: {e}")
                disconnected.append(connection)
        
        # Clean up disconnected clients
        for conn in disconnected:
            self.disconnect(conn)


# Global logger instance
logger = Logger()
