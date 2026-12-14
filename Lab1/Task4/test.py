
import asyncio

from aioquic.asyncio import connect, QuicConnectionProtocol
from aioquic.quic.configuration import QuicConfiguration
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import HeadersReceived, DataReceived


class H3Client(QuicConnectionProtocol):

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.http = H3Connection(self._quic)
        self.done = asyncio.Event()

    def quic_event_received(self, event):
        for http_event in self.http.handle_event(event):

            if isinstance(http_event, HeadersReceived):
                print("HEADERS:", http_event.headers)

            elif isinstance(http_event, DataReceived):
                print("BODY:", http_event.data.decode(errors="replace"))

                if http_event.stream_ended:
                    self.done.set()


async def main():
    config = QuicConfiguration(
        is_client=True,
        alpn_protocols=["h3"]
    )

    config.verify_mode = False
    config.server_name = "server.netsec.lab"

    async with connect(
        "127.0.0.1",
        4433,
        configuration=config,
        create_protocol=H3Client
    ) as client:

        print("HTTP/3 connected!")

        stream_id = client._quic.get_next_available_stream_id()

        client.http.send_headers(
            stream_id,
            [
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"localhost:4433"),
                (b":path", b"/proto"),
            ],
            end_stream=True
        )

        client.transmit()

        await asyncio.wait_for(client.done.wait(), timeout=10)


asyncio.run(main())
