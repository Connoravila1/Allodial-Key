"""BLE transport logic, with a fake ATT server in place of a Bluetooth socket."""

import struct
import unittest

from authority import ble, cbor
from authority.device import Device

S, W, N = ble.SERVICE_UUID, ble.WRITE_UUID, ble.NOTIFY_UUID


def u(x):
    return ble.uuid_bytes(x)


class FakeServer:
    """Plays the device's ATT server.  send() takes our PDU, recv() gives the
    next PDU for us.  Service 0x10-0x15; write declaration 0x11, value 0x12;
    indicate declaration 0x13, value 0x14, its CCCD 0x15."""

    def __init__(self, write_props=ble.PROP_WRITE, mtu=517, fail_cccd=None):
        self.out = []
        self.written = []
        self.confirmed = 0
        self.cccd = None
        self.write_props = write_props
        self.mtu = mtu
        self.fail_cccd = fail_cccd
        self.closed = False

    def settimeout(self, t):
        pass

    def close(self):
        self.closed = True

    def push(self, pdu):
        self.out.append(pdu)

    def recv(self, n):
        if not self.out:
            raise TimeoutError
        return self.out.pop(0)

    def send(self, pdu):
        op = pdu[0]
        if op == ble.MTU_REQ:
            self.push(struct.pack('<BH', ble.MTU_RSP, self.mtu))
        elif op == ble.READ_BY_GROUP_REQ:
            start = struct.unpack('<H', pdu[1:3])[0]
            if start > 0x0010:
                self.push(ble.error_rsp(op, start, ble.ATT_NOT_FOUND))
            else:
                self.push(bytes([ble.READ_BY_GROUP_RSP, 20]) + struct.pack('<HH', 0x10, 0x15) + u(S))
        elif op == ble.READ_BY_TYPE_REQ:
            start = struct.unpack('<H', pdu[1:3])[0]
            decls = [(0x11, self.write_props, 0x12, W), (0x13, ble.PROP_INDICATE | 0x02, 0x14, N)]
            left = [d for d in decls if d[0] >= start]
            if left:  # one record per response, as a small-MTU server would
                h, props, vh, uid = left[0]
                self.push(bytes([ble.READ_BY_TYPE_RSP, 21]) + struct.pack('<HBH', h, props, vh) + u(uid))
            else:
                self.push(ble.error_rsp(op, start, ble.ATT_NOT_FOUND))
        elif op == ble.FIND_INFO_REQ:
            self.push(bytes([ble.FIND_INFO_RSP, 1]) + struct.pack('<HH', 0x15, ble.CCCD))
        elif op == ble.WRITE_REQ:
            handle = struct.unpack('<H', pdu[1:3])[0]
            if handle == 0x15:
                if self.fail_cccd:
                    self.push(ble.error_rsp(op, handle, self.fail_cccd))
                    return
                self.cccd = struct.unpack('<H', pdu[3:])[0]
            else:
                self.written.append(pdu[3:])
            self.push(bytes([ble.WRITE_RSP]))
        elif op == ble.WRITE_CMD:
            self.written.append(pdu[3:])
        elif op == ble.CONFIRMATION:
            self.confirmed += 1

    def indicate(self, value, handle=0x14):
        self.push(struct.pack('<BH', ble.INDICATION, handle) + value)


class PduTests(unittest.TestCase):
    def test_uuid_roundtrip(self):
        self.assertEqual(u(0x2800), b'\x00\x28')
        self.assertEqual(ble.uuid_from_bytes(u(S)), S)
        self.assertEqual(u(S)[-1], 0x6e)  # little-endian: first byte of the text is last
        self.assertEqual(u(S)[12:14], b'\x01\x00')

    def test_requests(self):
        self.assertEqual(ble.mtu_req(517), bytes([2, 0x05, 0x02]))
        self.assertEqual(ble.read_by_group_req(1, 0xffff, ble.PRIMARY_SERVICE), bytes.fromhex('10' '0100' 'ffff' '0028'))
        self.assertEqual(ble.read_by_type_req(0x10, 0x16, ble.CHARACTERISTIC), bytes.fromhex('08' '1000' '1600' '0328'))
        self.assertEqual(ble.find_info_req(0x14, 0x16), bytes.fromhex('04' '1400' '1600'))
        self.assertEqual(ble.write_req(0x13, b'ab'), bytes.fromhex('12' '1300' '6162'))

    def test_parse_group(self):
        pdu = bytes([ble.READ_BY_GROUP_RSP, 6]) + struct.pack('<HHH', 1, 5, 0x1800) + struct.pack('<HHH', 6, 9, 0x1801)
        self.assertEqual(ble.parse_group_rsp(pdu), [(1, 5, 0x1800), (6, 9, 0x1801)])
        pdu = bytes([ble.READ_BY_GROUP_RSP, 20]) + struct.pack('<HH', 0x10, 0x16) + u(S)
        self.assertEqual(ble.parse_group_rsp(pdu), [(0x10, 0x16, S)])

    def test_parse_rejects_bad_lengths(self):
        with self.assertRaises(ValueError):
            ble.parse_group_rsp(bytes([ble.READ_BY_GROUP_RSP, 6, 1, 2, 3]))
        with self.assertRaises(ValueError):
            ble.parse_find_info_rsp(bytes([ble.FIND_INFO_RSP, 3, 0, 0, 0, 0]))
        with self.assertRaises(ValueError):
            ble.parse_mtu_rsp(b'\x03\x01')
        with self.assertRaises(ValueError):
            ble.parse_error(b'\x01\x02')

    def test_parse_find_info(self):
        pdu = bytes([ble.FIND_INFO_RSP, 1]) + struct.pack('<HHHH', 7, 0x2803, 8, 0x2902)
        self.assertEqual(ble.parse_find_info_rsp(pdu), [(7, 0x2803), (8, 0x2902)])
        pdu = bytes([ble.FIND_INFO_RSP, 2]) + struct.pack('<H', 9) + u(N)
        self.assertEqual(ble.parse_find_info_rsp(pdu), [(9, N)])

    def test_chunks_and_write_size(self):
        self.assertEqual(ble.write_size(517), 512)
        self.assertEqual(ble.write_size(23), 20)
        self.assertEqual(ble.write_size(300), 297)
        data = bytes(range(250))
        parts = ble.chunks(data, 100)
        self.assertEqual([len(p) for p in parts], [100, 100, 50])
        self.assertEqual(b''.join(parts), data)
        self.assertEqual(ble.chunks(b'', 10), [])

    def test_parse_address(self):
        self.assertEqual(ble.parse_address('aa:bb:cc:dd:ee:ff'), ('AA:BB:CC:DD:EE:FF', 'public'))
        self.assertEqual(ble.parse_address('AA:BB:CC:DD:EE:FF/random'), ('AA:BB:CC:DD:EE:FF', 'random'))
        for bad in ('', 'AA:BB:CC:DD:EE', 'AA:BB:CC:DD:EE:GG', 'AA:BB:CC:DD:EE:FF/static'):
            with self.assertRaises(ValueError):
                ble.parse_address(bad)

    def test_sockaddr(self):
        raw = bytes(ble.sockaddr_l2('01:02:03:04:05:06', ble.BDADDR_LE_RANDOM))
        self.assertEqual(len(raw), 14)  # padded to the C struct's alignment
        self.assertEqual(raw[2:4], b'\0\0')               # psm
        self.assertEqual(raw[4:10], bytes([6, 5, 4, 3, 2, 1]))  # reversed
        self.assertEqual(raw[10:12], b'\x04\x00')         # cid 4, little-endian
        self.assertEqual(ble.sockaddr_l2('01:02:03:04:05:06', 2).bdaddr_type, 2)


class LinkTests(unittest.TestCase):
    def test_discovery_and_subscribe(self):
        srv = FakeServer()
        link = ble.Link(srv)
        self.assertEqual((link.write_handle, link.notify_handle), (0x12, 0x14))
        self.assertEqual(srv.cccd, 2)  # indications
        self.assertEqual(link.mtu, 517)
        self.assertTrue(link.write_with_response)

    def test_mtu_is_the_smaller(self):
        self.assertEqual(ble.Link(FakeServer(mtu=185)).mtu, 185)
        self.assertEqual(ble.Link(FakeServer(mtu=5)).mtu, ble.DEFAULT_MTU)

    def test_write_chunks(self):
        srv = FakeServer(mtu=100)
        link = ble.Link(srv)
        link.write(bytes(250))
        self.assertEqual([len(w) for w in srv.written], [97, 97, 56])

    def test_write_command_when_only_that_is_allowed(self):
        srv = FakeServer(write_props=ble.PROP_WRITE_NO_RSP)
        link = ble.Link(srv)
        self.assertFalse(link.write_with_response)
        link.write(b'hello')
        self.assertEqual(srv.written, [b'hello'])

    def test_unwritable_characteristic(self):
        with self.assertRaises(ble.BleError):
            ble.Link(FakeServer(write_props=0x02))

    def test_unpaired_hint(self):
        with self.assertRaises(ble.AttError) as c:
            ble.Link(FakeServer(fail_cccd=0x0f))
        self.assertIn('paired', str(c.exception))

    def test_indications_are_confirmed_and_reassembled(self):
        srv = FakeServer()
        link = ble.Link(srv)
        srv.indicate(b'abc')
        srv.indicate(b'def')
        srv.indicate(b'zzz', handle=0x99)  # not ours: confirmed, not delivered
        self.assertEqual(link.read(1), b'abc')
        self.assertEqual(link.read(1), b'def')
        self.assertEqual(link.read(0.05), b'')
        self.assertEqual(srv.confirmed, 3)

    def test_indication_during_write_is_kept(self):
        srv = FakeServer()
        link = ble.Link(srv)
        srv.indicate(b'xy')
        link.write(b'q')
        self.assertEqual(srv.confirmed, 1)
        self.assertEqual(link.read(1), b'xy')

    def test_peer_request_is_refused(self):
        srv = FakeServer()
        link = ble.Link(srv)
        sent = []
        orig = srv.send
        srv.send = lambda p: (sent.append(p), orig(p))[1]
        srv.push(bytes([0x0a, 1, 0]))  # peer Read Request
        self.assertEqual(link.read(0.05), b'')
        self.assertEqual(sent[0], ble.error_rsp(0x0a, 0, ble.ATT_REQUEST_NOT_SUPPORTED))

    def test_wrong_device(self):
        srv = FakeServer()
        orig = srv.send

        def send(pdu):
            if pdu[0] == ble.READ_BY_GROUP_REQ:
                if struct.unpack('<H', pdu[1:3])[0] > 1:
                    srv.push(ble.error_rsp(pdu[0], 6, ble.ATT_NOT_FOUND))
                else:  # only the generic access service
                    srv.push(bytes([ble.READ_BY_GROUP_RSP, 6]) + struct.pack('<HHH', 1, 5, 0x1800))
            else:
                orig(pdu)
        srv.send = send
        with self.assertRaises(ble.BleError):
            ble.Link(srv)

    def test_disconnect(self):
        srv = FakeServer()
        link = ble.Link(srv)
        srv.recv = lambda n: b''
        with self.assertRaises(ConnectionError):
            link.read(1)

    def test_cbor_stream_across_indications(self):
        """A reply split across indications reaches the Device's reader whole."""
        srv = FakeServer()
        dev = Device(ble.Link(srv))
        reply = cbor.encode({'id': '1', 'result': {'v': b'\x01' * 700}})
        for i in range(0, len(reply), 200):
            srv.indicate(reply[i:i + 200])
        self.assertEqual(dev.call('x', timeout=2), {'v': b'\x01' * 700})


if __name__ == '__main__':
    unittest.main()
