"""Run only on loopback. Emit the first datagram received at each endpoint after a verified echo."""
import asyncio
import base64
import datetime
import ipaddress
import json

from aioquic.asyncio import QuicConnectionProtocol, connect, serve
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.packet import QuicProtocolVersion
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


HOST = "127.0.0.1"


async def exchange(version):
    received = {}
    finished = asyncio.Event()

    class Endpoint(QuicConnectionProtocol):
        def datagram_received(self, data, addr):
            direction = "client" if self._quic.configuration.is_client else "server"
            received.setdefault(direction, base64.b64encode(data).decode("ascii"))
            super().datagram_received(data, addr)

    async def echo(reader, writer):
        writer.write(await reader.read())
        writer.write_eof()
        await writer.drain()
        finished.set()

    # Ephemeral credentials trusted by this test client only.
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, HOST)])
    now = datetime.datetime.now(datetime.timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(minutes=5))
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(HOST))]), False)
        .sign(key, hashes.SHA256())
    )
    server_config = QuicConfiguration(is_client=False, supported_versions=[version],
                                      certificate=certificate, private_key=key)
    client_config = QuicConfiguration(is_client=True, supported_versions=[version],
                                      cadata=certificate.public_bytes(serialization.Encoding.PEM))
    server = await serve(HOST, 0, configuration=server_config, create_protocol=Endpoint,
                         stream_handler=lambda r, w: asyncio.create_task(echo(r, w)))
    try:
        port = server._transport.get_extra_info("sockname")[1]
        async with connect(HOST, port, configuration=client_config, create_protocol=Endpoint) as client:
            reader, writer = await client.create_stream()
            writer.write(b"networkispr-quic-test")
            writer.write_eof()
            if await reader.read() != b"networkispr-quic-test":
                raise RuntimeError("Echo mismatch")
            await finished.wait()
        return received
    finally:
        server.close()


async def main():
    results = []
    for version in (QuicProtocolVersion.VERSION_1, QuicProtocolVersion.VERSION_2):
        results.append(await asyncio.wait_for(exchange(version), timeout=10))
    print(json.dumps(results))


if __name__ == "__main__":
    asyncio.run(main())
