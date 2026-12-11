"""Optional MTProto transport extensions for pyTelegramBotAPI.

The package currently exposes the WSS connection layer. Bot API method and
update compatibility adapters are being developed separately.
"""
from .websocket import (
    ConnectionTcpWebSocket,
    ConnectionTcpWebSocketIntermediate,
    ConnectionTcpWebSocketRandomizedIntermediate,
    WebSocketObfuscatedIO,
)

__all__ = [
    "ConnectionTcpWebSocket",
    "ConnectionTcpWebSocketIntermediate",
    "ConnectionTcpWebSocketRandomizedIntermediate",
    "WebSocketObfuscatedIO",
]
