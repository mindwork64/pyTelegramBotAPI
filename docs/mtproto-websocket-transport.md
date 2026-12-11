# Embedded Telegram WSS / MTProto transport

## Objective

Provide an in-process MTProto connection for Telegram's binary WebSocket
gateway, so a bot process does not need to launch a separate local
`tg-ws-proxy` server. The existing HTTP Bot API backend remains unchanged.

## Current implementation boundary

This first milestone adds a Telethon `Connection` implementation:

- TLS WebSocket connection to `kwsN.web.telegram.org`;
- WebSocket subprotocol `binary` and binary-message framing;
- MTProto obfuscated2 header containing the packet codec tag and signed DC id;
- continuous AES-CTR stream encryption/decryption;
- abridged, intermediate and randomized-intermediate packet codecs;
- media DC fallback from `kwsN-1` to `kwsN`;
- test DC routing through `/apiws_test`.

It does **not** yet translate `pyTelegramBotAPI` methods, types or update
handlers into MTProto. It also does not implement webhook emulation,
Bot API file-id translation, or every Bot API method. Those belong to the
next compatibility-backend milestones.

## Installation

Install the optional dependency:

```bash
pip install "pyTelegramBotAPI[mtproto]"
```

The WSS implementation uses `aiohttp`, already present in the base package,
and Telethon's MTProto connection/crypto implementation.

## Experimental use with Telethon

The connection can be used directly with Telethon while the Bot API adapter
is being developed:

```python
import asyncio
from telethon import TelegramClient
from telebot.ext.mtproto import ConnectionTcpWebSocket

API_ID = 123456
API_HASH = "your_api_hash"
BOT_TOKEN = "123456:your_bot_token"

async def main():
    client = TelegramClient(
        "bot-session",
        API_ID,
        API_HASH,
        connection=ConnectionTcpWebSocket,
    )
    await client.start(bot_token=BOT_TOKEN)
    try:
        me = await client.get_me()
        print(me)
        await client.run_until_disconnected()
    finally:
        await client.disconnect()

asyncio.run(main())
```

The connection class is also available in intermediate and
randomized-intermediate variants:

- `ConnectionTcpWebSocketIntermediate`
- `ConnectionTcpWebSocketRandomizedIntermediate`

## Protocol notes

The transport follows the client-facing relay behavior used by
[Flowseal/tg-ws-proxy](https://github.com/Flowseal/tg-ws-proxy). The WSS
gateway receives the 64-byte obfuscated2 header as the first binary WebSocket
message. Its encrypted tail contains the packet codec's four-byte
`obfuscate_tag`, a signed little-endian 16-bit DC id, and two random bytes.

The outbound AES-CTR state is advanced over the complete 64-byte header.
The inbound AES-CTR state starts at offset zero because the gateway does not
send a second obfuscation header. Subsequent MTProto packets are encrypted
continuously and carried in binary WebSocket messages.

Gateway routing follows the public `tg-ws-proxy` behavior:

- regular DC: `wss://kwsN.web.telegram.org/apiws`;
- media DC: try `kwsN-1.web.telegram.org/apiws`, then `kwsN`;
- test DC: use `/apiws_test`;
- special DC 203: use the DC 2 WebSocket gateway.

TLS certificate verification is enabled by default. The class accepts
Telethon's standard connection constructor contract; connection timeout
defaults to 15 seconds. The Telethon TCP `proxy` and `local_addr` options
are rejected rather than silently ignored. This first version connects
directly to the Telegram WSS domains; it does not yet include Cloudflare
Worker/fronting fallback routes from the full tg-ws-proxy server.

This is the **upstream WSS client side**, not an embedded copy of the
local MTProxy listener. It therefore does not accept or require the local
proxy's MTProxy secret. It sends the relay-side obfuscated2 header directly
inside the first binary WebSocket frame; bot identity is established later
with Telegram's Bot Token authorization over MTProto.

## Validation

The unit tests are offline and cover:

- encrypted obfuscated2 header structure and packet codec tags;
- signed regular/media/test DC identifiers;
- DC gateway selection;
- reading MTProto packet bytes across multiple WebSocket messages.

A successful local WSS handshake and bot-token authorization still need to
be verified from a network where the Telegram WSS endpoints are reachable.
