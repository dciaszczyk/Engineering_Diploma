"""
python3 -m unittest discover -s tests -t . -v
"""
import asyncio
import ipaddress
import unittest

from app import relay_list as rl

PUB_A = bytes([1]) * 32
PUB_B = bytes([2]) * 32
GOOD = "2001:db8::1"
GOOD_PACKED = ipaddress.IPv6Address(GOOD).packed


def reg(pub=PUB_A, kind=rl.KIND_RELAY, port=8080, peer=GOOD, now=None):
    return rl.handle_request(bytes([rl.OP_REGISTER, kind]) + port.to_bytes(2, "big") + pub, peer, now)


def hb(pub=PUB_A, peer=GOOD, now=None):
    return rl.handle_request(bytes([rl.OP_HEARTBEAT]) + pub, peer, now)


def lst(kind=rl.KIND_ANY, limit=255, now=None):
    return rl.handle_request(bytes([rl.OP_LIST, kind, limit]), GOOD, now)


def records(resp):
    assert resp[0] == rl.ST_OK
    count = resp[1]
    assert len(resp) == 2 + count * rl.RECORD.size
    return [rl.RECORD.unpack_from(resp, 2 + i * rl.RECORD.size) for i in range(count)]


class Base(unittest.TestCase):
    def setUp(self):
        rl.nodes.clear()
        self._max = rl.MAX_NODES
        self._timeout = rl.REQUEST_TIMEOUT

    def tearDown(self):
        rl.nodes.clear()
        rl.MAX_NODES = self._max
        rl.REQUEST_TIMEOUT = self._timeout


class TestHandleRequest(Base):
    def test_record_size_is_51(self):
        self.assertEqual(rl.RECORD.size, 51)

    def test_register_returns_status_and_client_ip(self):
        self.assertEqual(reg(), bytes([rl.ST_OK]) + GOOD_PACKED)

    def test_register_accepts_ula(self):
        self.assertEqual(reg(peer="fd00::5")[0], rl.ST_OK)

    def test_register_and_heartbeat_reject_bad_peers(self):
        for peer in ["192.168.1.5", "::ffff:192.168.1.5", "fe80::1", "fe80::1%eth0", "::1", "::", "ff02::1", "smiec", ""]:
            self.assertEqual(reg(peer=peer), bytes([rl.ST_BAD_ADDRESS]), peer)
            self.assertEqual(hb(peer=peer), bytes([rl.ST_BAD_ADDRESS]), peer)

    def test_register_validation(self):
        self.assertEqual(reg(kind=2), bytes([rl.ST_BAD_REQUEST]))
        self.assertEqual(reg(kind=0xFF), bytes([rl.ST_BAD_REQUEST]))
        self.assertEqual(reg(port=0), bytes([rl.ST_BAD_REQUEST]))
        self.assertEqual(len(rl.nodes), 0)

    def test_malformed_requests(self):
        for req in [b"", b"X", b"R", b"R" + bytes(34), b"R" + bytes(36), b"H" + bytes(31), b"H" + bytes(33), b"L\xff", b"L\xff\x01\x00"]:
            self.assertEqual(rl.handle_request(req, GOOD), bytes([rl.ST_BAD_REQUEST]), req)

    def test_heartbeat_unknown_and_known(self):
        self.assertEqual(hb(), bytes([rl.ST_UNKNOWN_NODE]))
        reg()
        self.assertEqual(hb(), bytes([rl.ST_OK]))

    def test_heartbeat_updates_ip_and_last_seen(self):
        reg(now=100.0)
        self.assertEqual(hb(peer="2001:db8::2", now=150.0), bytes([rl.ST_OK]))
        node = rl.nodes[PUB_A]
        self.assertEqual(node["ip"], ipaddress.IPv6Address("2001:db8::2").packed)
        self.assertEqual(node["last_seen"], 150.0)

    def test_reregister_overwrites(self):
        reg(kind=rl.KIND_RELAY, port=1111)
        reg(kind=rl.KIND_SERVICE, port=2222)
        (kind, port, _, pub), = records(lst())
        self.assertEqual((kind, port, pub), (rl.KIND_SERVICE, 2222, PUB_A))

    def test_list_record_layout(self):
        reg(port=0x1F90)
        resp = lst()
        self.assertEqual(resp[:2], bytes([rl.ST_OK, 1]))
        rec = resp[2:]
        self.assertEqual(rec[0], rl.KIND_RELAY)
        self.assertEqual(rec[1:3], b"\x1f\x90")        # big-endian
        self.assertEqual(rec[3:19], GOOD_PACKED)
        self.assertEqual(rec[19:51], PUB_A)

    def test_list_filter_and_limit(self):
        reg(PUB_A, rl.KIND_RELAY)
        reg(PUB_B, rl.KIND_SERVICE)
        self.assertEqual(len(records(lst())), 2)
        self.assertEqual([r[0] for r in records(lst(rl.KIND_RELAY))], [rl.KIND_RELAY])
        self.assertEqual([r[0] for r in records(lst(rl.KIND_SERVICE))], [rl.KIND_SERVICE])
        self.assertEqual(len(records(lst(limit=1))), 1)
        self.assertEqual(lst(limit=0), bytes([rl.ST_OK, 0]))
        self.assertEqual(lst(kind=9), bytes([rl.ST_BAD_REQUEST]))

    def test_list_hides_expired(self):
        reg(now=1000.0)
        self.assertEqual(len(records(lst(now=1000.0 + rl.TTL))), 1)
        self.assertEqual(lst(now=1000.0 + rl.TTL + 1), bytes([rl.ST_OK, 0]))

    def test_list_works_for_ipv4_peer(self):
        reg()
        self.assertEqual(rl.handle_request(b"L\xff\x05", "192.168.1.5")[:2], bytes([rl.ST_OK, 1]))

    def test_node_cap(self):
        rl.MAX_NODES = 1
        self.assertEqual(reg(PUB_A)[0], rl.ST_OK)
        self.assertEqual(reg(PUB_B), bytes([rl.ST_FULL]))
        self.assertEqual(reg(PUB_A)[0], rl.ST_OK)       # istniejący można odświeżać


async def exchange(port, payload: bytes, wait_eof=True) -> bytes:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    if payload:
        writer.write(payload)
        await writer.drain()
    data = await asyncio.wait_for(reader.read(-1), 3)    # czyta do EOF: serwer musi sam zamknąć
    writer.close()
    return data


class TestOverTcp(Base):
    """Prawdziwe gniazda przez IPv4 loopback (w CI może nie być IPv6). Klient IPv4 jest
    odrzucany przy R/H z założenia, ale 'L' działa - to wystarcza do sprawdzenia ramkowania."""

    def run_server(self, scenario):
        async def go():
            server = await asyncio.start_server(rl.handle_connection, "127.0.0.1", 0)
            port = server.sockets[0].getsockname()[1]
            try:
                await scenario(port)
            finally:
                server.close()
                await server.wait_closed()
        asyncio.run(go())

    def test_list_and_server_closes_first(self):
        reg()
        async def s(port):
            self.assertEqual((await exchange(port, b"L\xff\x05"))[:2], bytes([rl.ST_OK, 1]))
        self.run_server(s)

    def test_bad_op_and_bad_peer(self):
        async def s(port):
            self.assertEqual(await exchange(port, b"X"), bytes([rl.ST_BAD_REQUEST]))
            req = b"R\x00\x1f\x90" + PUB_A
            self.assertEqual(await exchange(port, req), bytes([rl.ST_BAD_ADDRESS]))   # peer = IPv4
        self.run_server(s)

    def test_request_split_into_small_tcp_segments(self):
        reg()
        async def s(port):
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            for b in b"L\xff\x05":
                writer.write(bytes([b]))
                await writer.drain()
                await asyncio.sleep(0.02)
            self.assertEqual((await reader.read(-1))[:2], bytes([rl.ST_OK, 1]))
            writer.close()
        self.run_server(s)

    def test_partial_request_then_close_does_not_break_server(self):
        async def s(port):
            r, w = await asyncio.open_connection("127.0.0.1", port)
            w.write(b"R\x00\x1f")
            await w.drain()
            w.close()
            await asyncio.sleep(0.05)
            self.assertEqual(await exchange(port, b"L\xff\x05"), bytes([rl.ST_OK, 0]))
        self.run_server(s)

    def test_stalled_client_is_dropped_after_timeout(self):
        rl.REQUEST_TIMEOUT = 0.2
        async def s(port):
            r, w = await asyncio.open_connection("127.0.0.1", port)
            w.write(b"R\x00")                                  # reszty nie ma
            await w.drain()
            self.assertEqual(await asyncio.wait_for(r.read(-1), 2), b"")   # EOF bez odpowiedzi
            w.close()
        self.run_server(s)


if __name__ == "__main__":
    unittest.main()