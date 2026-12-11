"""MTProto over Telegram's WebSocket gateway.

This module supplies a Telethon Connection implementation. It connects
directly to Telegram's WSS gateway and speaks the binary WebSocket transport
used by the relay side of Flowseal's tg-ws-proxy.

It deliberately does not implement Bot API method translation; that belongs
to the higher-level MTProto compatibility backend.
"""
from __future__ import annotations

import asyncio
import os
from typing import Optional, Tuple

import aiohttp

try:
    from telethon.crypto import AESModeCTR
    from telethon.network.connection.connection import ObfuscatedConnection
    from telethon.network.connection.tcpabridged import AbridgedPacketCodec
    from telethon.network.connection.tcpintermediate import (
        IntermediatePacketCodec,
        RandomizedIntermediatePacketCodec,
    )
except ImportError as exc:  # pragma: no cover - depends on optional extra
    raise ImportError(
        "The MTProto transport requires the optional dependency. "
        'Install it with: pip install "pyTelegramBotAPI[mtproto]"'
    ) from exc


_HANDSHAKE_SIZE = 64
_RESERVED_FIRST_BYTES = {0xEF}
_RESERVED_STARTS = (
    b"HEAD",
    b"POST",
    b"GET ",
    b"PVrG",
    b"\xee\xee\xee\xee",
    b"\xdd\xdd\xdd\xdd",
    b"\x16\x03\x01\x02",
    b"OPTI",
)
_ZERO_CONTINUE = b"\x00\x00\x00\x00"
_MAX_WEBSOCKET_MESSAGE_SIZE = 16 * 1024 * 1024


def _route_for_dc(dc_id: int) -> Tuple[Tuple[str, ...], str]:
    """Return WSS host candidates and path for a signed Telegram DC id.

    Negative ids select a media route. Test DC ids use the 10000 offset,
    matching tg-ws-proxy's /apiws_test routing convention.
    """
    raw_dc = int(dc_id)
    is_media = raw_dc < 0
    dc = abs(raw_dc)
    is_test = dc >= 10000
    if is_test:
        dc -= 10000
    if dc <= 0:
        raise ValueError(f"Invalid Telegram DC id: {dc_id!r}")

    # Telegram's special DC 203 is served through DC 2's WebSocket gateway.
    if dc == 203:
        dc = 2

    if is_media:
        domains = (
            f"kws{dc}-1.web.telegram.org",
            f"kws{dc}.web.telegram.org",
        )
    else:
        domains = (f"kws{dc}.web.telegram.org",)

    return domains, "/apiws_test" if is_test else "/apiws"


class _WebSocketByteReader:
    """Expose binary WebSocket messages as a continuous byte stream."""

    def __init__(self, websocket: aiohttp.ClientWebSocketResponse):
        self._websocket = websocket
        self._buffer = bytearray()
        self._closed = False

    async def readexactly(self, count: int) -> bytes:
        if count < 0:
            raise ValueError("readexactly count must be non-negative")
        if count == 0:
            return b""

        while len(self._buffer) < count and not self._closed:
            message = await self._websocket.receive()
            if message.type == aiohttp.WSMsgType.BINARY:
                self._buffer.extend(message.data)
            elif message.type in (
                aiohttp.WSMsgType.PING,
                aiohttp.WSMsgType.PONG,
            ):
                continue
            elif message.type == aiohttp.WSMsgType.TEXT:
                raise ConnectionError(
                    "Telegram WSS transport returned a text frame; "
                    "only binary MTProto frames are supported"
                )
            elif message.type in (
                aiohttp.WSMsgType.CLOSE,
                aiohttp.WSMsgType.CLOSED,
                aiohttp.WSMsgType.CLOSING,
                aiohttp.WSMsgType.ERROR,
            ):
                self._closed = True
                error = self._websocket.exception()
                if error is not None:
                    raise error

        if len(self._buffer) < count:
            partial = bytes(self._buffer)
            self._buffer.clear()
            raise asyncio.IncompleteReadError(partial, count)

        result = bytes(self._buffer[:count])
        del self._buffer[:count]
        return result


class _WebSocketByteWriter:
    """Expose buffered byte-stream writes as binary WebSocket messages."""

    def __init__(
        self,
        websocket: aiohttp.ClientWebSocketResponse,
        session: aiohttp.ClientSession,
    ):
        self._websocket = websocket
        self._session = session
        self._buffer = bytearray()
        self._close_task: Optional[asyncio.Task] = None
        self._closed = False

    def write(self, data: bytes) -> None:
        if self._closed:
            raise ConnectionError("Telegram WSS connection is closed")
        self._buffer.extend(data)

    async def drain(self) -> None:
        if self._closed:
            raise ConnectionError("Telegram WSS connection is closed")
        if not self._buffer:
            return
        payload = bytes(self._buffer)
        self._buffer.clear()
        await self._websocket.send_bytes(payload)

    def close(self) -> None:
        if self._close_task is None:
            self._closed = True
            self._close_task = asyncio.create_task(self._close())

    async def _close(self) -> None:
        try:
            if not self._websocket.closed:
                await self._websocket.close()
        finally:
            if not self._session.closed:
                await self._session.close()

    async def wait_closed(self) -> None:
        self.close()
        if self._close_task is not None:
            await self._close_task


class WebSocketObfuscatedIO:
    """MTProto obfuscated2 framing for the Telegram WSS gateway.

    The first 64-byte binary WebSocket message contains the obfuscation
    header. Its encrypted tail carries the packet codec tag and signed DC id.
    The outbound AES-CTR stream is advanced by the complete header; the
    inbound stream starts at offset zero, as the gateway does not send a
    second obfuscation header.
    """

    header: bytes

    def __init__(self, connection: "ConnectionTcpWebSocket"):
        self._reader = connection._reader
        self._writer = connection._writer
        (
            self.header,
            self._encrypt,
            self._decrypt,
        ) = self.create_header(connection._dc_id, connection.packet_codec)

    @staticmethod
    def create_header(dc_id: int, packet_codec):
        if _HANDSHAKE_SIZE != 64:
            raise RuntimeError("Unexpected MTProto obfuscation header size")

        tag = getattr(packet_codec, "obfuscate_tag", None)
        if not isinstance(tag, bytes) or len(tag) != 4:
            raise ValueError("Packet codec must define a four-byte obfuscate_tag")

        dc_id = int(dc_id)
        if not -32768 <= dc_id <= 32767 or dc_id == 0:
            raise ValueError(f"DC id cannot be encoded as signed int16: {dc_id}")

        header = bytearray(os.urandom(_HANDSHAKE_SIZE))
        while (
            header[0] in _RESERVED_FIRST_BYTES
            or bytes(header[:4]) in _RESERVED_STARTS
            or bytes(header[4:8]) == _ZERO_CONTINUE
        ):
            header = bytearray(os.urandom(_HANDSHAKE_SIZE))

        # Standard obfuscated2 key material. The WSS gateway receives the
        # relay-side header, so no MTProxy secret is mixed into these keys.
        encrypt_key = bytes(header[8:40])
        encrypt_iv = bytes(header[40:56])
        reversed_material = bytes(header[55:7:-1])
        decrypt_key = reversed_material[:32]
        decrypt_iv = reversed_material[32:48]

        encryptor = AESModeCTR(encrypt_key, encrypt_iv)
        decryptor = AESModeCTR(decrypt_key, decrypt_iv)

        header[56:60] = tag
        header[60:62] = dc_id.to_bytes(2, "little", signed=True)

        encrypted_header = encryptor.encrypt(bytes(header))
        header[56:64] = encrypted_header[56:64]

        return bytes(header), encryptor, decryptor

    async def readexactly(self, count: int) -> bytes:
        ciphertext = await self._reader.readexactly(count)
        return self._decrypt.encrypt(ciphertext)

    def write(self, data: bytes) -> None:
        self._writer.write(self._encrypt.encrypt(data))


class ConnectionTcpWebSocket(ObfuscatedConnection):
    """Telethon connection class for Telegram's direct WSS MTProto gateway.

    It can be passed as Telethon's connection argument. DC id is supplied by
    Telethon and selects the corresponding kwsN gateway.
    """

    packet_codec = AbridgedPacketCodec
    obfuscated_io = WebSocketObfuscatedIO
    connect_timeout = 15.0
    max_message_size = _MAX_WEBSOCKET_MESSAGE_SIZE

    def __init__(
        self,
        ip,
        port,
        dc_id,
        *,
        loggers,
        proxy=None,
        local_addr=None,
    ):
        # WSS is the transport itself, not an HTTP/SOCKS proxy. Fail fast
        # rather than silently ignoring Telethon's TCP proxy/bind options.
        if proxy is not None:
            raise ValueError(
                "Telethon's proxy option is not used by the direct WSS transport"
            )
        if local_addr is not None:
            raise ValueError(
                "Telethon's local_addr option is not supported by the WSS transport"
            )

        # The WSS gateway chooses the actual Telegram DC. Keep the standard
        # Telethon constructor contract, but do not use its TCP endpoint.
        super().__init__(
            ip,
            port,
            dc_id,
            loggers=loggers,
            proxy=None,
            local_addr=None,
        )
        self._ws_session: Optional[aiohttp.ClientSession] = None
        self._ws: Optional[aiohttp.ClientWebSocketResponse] = None
        self._ws_domain: Optional[str] = None

    async def _connect(self, timeout=None, ssl=None):
        domains, path = _route_for_dc(self._dc_id)
        connect_timeout = (
            self.connect_timeout if timeout is None else float(timeout)
        )
        ssl_setting = True if ssl is None else ssl
        session = aiohttp.ClientSession()
        websocket = None
        failures = []

        try:
            for domain in domains:
                url = f"https://{domain}{path}"
                try:
                    websocket = await asyncio.wait_for(
                        session.ws_connect(
                            url,
                            protocols=("binary",),
                            autoping=True,
                            autoclose=True,
                            heartbeat=None,
                            compress=0,
                            max_msg_size=self.max_message_size,
                            ssl=ssl_setting,
                        ),
                        timeout=connect_timeout,
                    )
                    self._ws_domain = domain
                    break
                except (aiohttp.ClientError, asyncio.TimeoutError, OSError) as exc:
                    failures.append(f"{domain}: {exc}")

            if websocket is None:
                details = "; ".join(failures) or "no gateway candidates"
                raise ConnectionError(
                    f"Could not establish Telegram WSS connection "
                    f"for DC {self._dc_id}: {details}"
                )

            self._ws_session = session
            self._ws = websocket
            self._reader = _WebSocketByteReader(websocket)
            self._writer = _WebSocketByteWriter(websocket, session)
            self._codec = self.packet_codec(self)

            self._init_conn()
            await self._writer.drain()
        except BaseException:
            if websocket is not None and not websocket.closed:
                await websocket.close()
            if not session.closed:
                await session.close()
            self._ws_session = None
            self._ws = None
            raise


class ConnectionTcpWebSocketIntermediate(ConnectionTcpWebSocket):
    """WSS transport using MTProto's intermediate packet codec."""

    packet_codec = IntermediatePacketCodec


class ConnectionTcpWebSocketRandomizedIntermediate(ConnectionTcpWebSocket):
    """WSS transport using MTProto's randomized-intermediate packet codec."""

    packet_codec = RandomizedIntermediatePacketCodec
