"""Offline tests for the optional MTProto-over-WSS transport."""
import asyncio
import struct
import unittest
from types import SimpleNamespace

try:
    from aiohttp import WSMsgType
    from telethon.crypto import AESModeCTR
    from telethon.network.connection.tcpabridged import AbridgedPacketCodec
    from telethon.network.connection.tcpintermediate import (
        IntermediatePacketCodec,
        RandomizedIntermediatePacketCodec,
    )
    from telebot.ext.mtproto.websocket import (
        WebSocketObfuscatedIO,
        _WebSocketByteReader,
        _route_for_dc,
    )
    MTProto_EXTRA_AVAILABLE = True
except ImportError:
    MTProto_EXTRA_AVAILABLE = False


@unittest.skipUnless(
    MTProto_EXTRA_AVAILABLE,
    'Install pyTelegramBotAPI[mtproto] to run these tests',
)
class TestWSSHandshake(unittest.TestCase):
    def test_header_encodes_packet_tag_and_signed_dc_id(self):
        codecs = (
            AbridgedPacketCodec,
            IntermediatePacketCodec,
            RandomizedIntermediatePacketCodec,
        )
        for codec in codecs:
            for dc_id in (2, -2, 10002, -10002):
                with self.subTest(codec=codec.__name__, dc_id=dc_id):
                    header, _encryptor, _decryptor = (
                        WebSocketObfuscatedIO.create_header(dc_id, codec)
                    )

                    self.assertEqual(len(header), 64)
                    self.assertNotEqual(header[0], 0xEF)

                    # The key/IV are intentionally carried in clear bytes
                    # 8..55. Decrypting the header recovers its encrypted
                    # protocol tag and signed DC selector.
                    decryptor = AESModeCTR(header[8:40], header[40:56])
                    decoded = decryptor.decrypt(header)
                    self.assertEqual(decoded[56:60], codec.obfuscate_tag)
                    decoded_dc = struct.unpack_from("<h", decoded, 60)[0]
                    self.assertEqual(decoded_dc, dc_id)

    def test_aes_ctr_stream_offsets_match_relay_protocol(self):
        header, outbound_encryptor, inbound_decryptor = (
            WebSocketObfuscatedIO.create_header(2, AbridgedPacketCodec)
        )

        outbound_plain = b"outbound MTProto packet"
        outbound_cipher = outbound_encryptor.encrypt(outbound_plain)

        # The gateway's outbound decryptor advances over the 64-byte header
        # before consuming client packets.
        gateway_outbound_decryptor = AESModeCTR(
            header[8:40], header[40:56]
        )
        gateway_outbound_decryptor.decrypt(b"\\x00" * 64)
        self.assertEqual(
            gateway_outbound_decryptor.decrypt(outbound_cipher),
            outbound_plain,
        )

        # The reverse-direction stream starts at offset zero: the gateway
        # does not send a second 64-byte obfuscation header.
        reverse_material = bytes(header[55:7:-1])
        gateway_inbound_encryptor = AESModeCTR(
            reverse_material[:32], reverse_material[32:48]
        )
        inbound_plain = b"inbound MTProto response"
        inbound_cipher = gateway_inbound_encryptor.encrypt(inbound_plain)
        self.assertEqual(
            inbound_decryptor.encrypt(inbound_cipher),
            inbound_plain,
        )

    def test_media_and_test_dc_routing(self):
        domains, path = _route_for_dc(2)
        self.assertEqual(domains, ("kws2.web.telegram.org",))
        self.assertEqual(path, "/apiws")

        domains, path = _route_for_dc(-2)
        self.assertEqual(
            domains,
            ("kws2-1.web.telegram.org", "kws2.web.telegram.org"),
        )
        self.assertEqual(path, "/apiws")

        domains, path = _route_for_dc(10002)
        self.assertEqual(domains, ("kws2.web.telegram.org",))
        self.assertEqual(path, "/apiws_test")

        domains, path = _route_for_dc(-10002)
        self.assertEqual(domains[0], "kws2-1.web.telegram.org")
        self.assertEqual(path, "/apiws_test")

    def test_special_dc_203_uses_dc2_gateway(self):
        domains, path = _route_for_dc(203)
        self.assertEqual(domains, ("kws2.web.telegram.org",))
        self.assertEqual(path, "/apiws")


@unittest.skipUnless(
    MTProto_EXTRA_AVAILABLE,
    'Install pyTelegramBotAPI[mtproto] to run these tests',
)
class TestWebSocketByteReader(unittest.IsolatedAsyncioTestCase):
    async def test_readexactly_spans_binary_messages(self):
        class FakeWebSocket:
            def __init__(self):
                self.messages = iter(
                    (
                        SimpleNamespace(type=WSMsgType.BINARY, data=b"ab"),
                        SimpleNamespace(type=WSMsgType.BINARY, data=b"cde"),
                    )
                )

            async def receive(self):
                return next(self.messages)

            def exception(self):
                return None

        reader = _WebSocketByteReader(FakeWebSocket())
        self.assertEqual(await reader.readexactly(3), b"abc")
        self.assertEqual(await reader.readexactly(2), b"de")

    async def test_close_raises_incomplete_read(self):
        class FakeWebSocket:
            async def receive(self):
                return SimpleNamespace(type=WSMsgType.CLOSED, data=None)

            def exception(self):
                return None

        reader = _WebSocketByteReader(FakeWebSocket())
        with self.assertRaises(asyncio.IncompleteReadError) as raised:
            await reader.readexactly(4)
        self.assertEqual(raised.exception.partial, b"")
        self.assertEqual(raised.exception.expected, 4)
