# SPDX-License-Identifier: Apache-2.0
import struct
import time
import unittest

from scapy.layers.l2 import Ether
from scapy.layers.ppp import PPPoE, PPPoED, PPP
from scapy.packet import Raw
from scapy.layers.inet import IP, UDP

from framework import VppTestCase
from asfframework import VppTestRunner
from config import config


@unittest.skipIf("pppoe" in config.excluded_plugins, "Exclude PPPoE plugin tests")
class TestPPPoEClient(VppTestCase):
    """Manually provisioned PPPoE client session"""

    def test_established_client(self):
        self.create_pg_interfaces(range(3))
        for pg in self.pg_interfaces:
            pg.admin_up()
            pg.config_ip4()
            pg.resolve_arp()

        wan, lan, other = self.pg_interfaces
        command = (
            f"create pppoe client session interface {wan.name} "
            f"peer-mac {wan.remote_mac} session-id 42"
        )
        name = self.vapi.cli(command).strip()
        try:
            self.assertTrue(name.startswith("pppoe_session"), name)
            self.assertIn("client-mode", self.vapi.cli("show pppoe session"))
            self.vapi.cli(f"set interface ip address {name} 192.0.2.2/32")
            self.vapi.cli(f"ip route add 198.51.100.1/32 via {name}")

            packet = (
                Ether(src=wan.remote_mac, dst=wan.local_mac)
                / PPPoE(sessionid=42)
                / PPP(proto=0x21)
                / IP(src="198.51.100.1", dst=lan.remote_ip4)
                / UDP(sport=1234, dport=5678)
            )
            received = self.send_and_expect(wan, [packet] * 5, lan)
            self.assertEqual(received[0][IP].dst, lan.remote_ip4)
            reply = (
                Ether(src=lan.remote_mac, dst=lan.local_mac)
                / IP(src=lan.remote_ip4, dst="198.51.100.1")
                / UDP(sport=5678, dport=1234)
            )
            encapsulated = self.send_and_expect(lan, [reply], wan)[0]
            self.assertEqual(encapsulated[PPPoE].sessionid, 42)
            self.assertEqual(encapsulated[Ether].dst, wan.remote_mac)
            self.assertEqual(encapsulated[IP].dst, "198.51.100.1")
            wrong = packet.copy()
            wrong[Ether].dst = other.local_mac
            self.send_and_assert_no_replies(other, [wrong] * 5)
        finally:
            if name.startswith("pppoe_session"):
                self.vapi.cli(f"ip route del 198.51.100.1/32 via {name}")
                self.vapi.cli(f"set interface ip address {name} 192.0.2.2/32 del")
                self.vapi.cli(command + " del")
        self.assertNotIn("client-mode", self.vapi.cli("show pppoe session"))

    @staticmethod
    def tag(tag_type, value=b""):
        return struct.pack("!HH", tag_type, len(value)) + value

    @staticmethod
    def find_tag(packet, wanted):
        data = bytes(packet[PPPoED].payload)
        while len(data) >= 4:
            tag_type, length = struct.unpack("!HH", data[:4])
            data = data[4:]
            if length > len(data):
                break
            if tag_type == wanted:
                return data[:length]
            data = data[length:]
        raise AssertionError(f"missing discovery tag {wanted:#x}")

    def test_native_discovery(self):
        """PADI/PADO/PADR/PADS with Host-Uniq and AC-Cookie echo"""
        self.create_pg_interfaces(range(1))
        wan = self.pg0
        wan.admin_up()
        self.pg_enable_capture(self.pg_interfaces)
        self.vapi.cli(f"pppoe client discovery start interface {wan.name}")
        try:
            padi = wan.get_capture(1, timeout=2)[0]
            self.assertEqual(padi[PPPoED].code, 0x09)
            token = self.find_tag(padi, 0x0103)
            service = self.tag(0x0101)
            host = self.tag(0x0103, token)
            cookie = b"test-cookie"
            relay = b"test-relay"
            pado = (
                Ether(src=wan.remote_mac, dst=wan.local_mac, type=0x8863)
                / PPPoED(code=0x07, sessionid=0)
                / Raw(
                    service + host + self.tag(0x0102, b"test-ac")
                    + self.tag(0x0104, cookie) + self.tag(0x0110, relay)
                )
            )
            padr = self.send_and_expect(wan, [pado], wan)[0]
            self.assertEqual(padr[PPPoED].code, 0x19)
            self.assertEqual(self.find_tag(padr, 0x0103), token)
            self.assertEqual(self.find_tag(padr, 0x0104), cookie)
            self.assertEqual(self.find_tag(padr, 0x0110), relay)
            pads = (
                Ether(src=wan.remote_mac, dst=wan.local_mac, type=0x8863)
                / PPPoED(code=0x65, sessionid=77)
                / Raw(service + host + self.tag(0x0110, relay))
            )
            req = self.send_and_expect(wan, [pads], wan)[0]
            self.assertEqual(req[PPPoE].sessionid, 77)
            # Read the LCP bytes directly; Scapy can dissect LCP into
            # different classes depending on the installed version.
            lcp = bytes(req[PPPoE].payload)
            self.assertEqual(lcp[:2], b"\xc0\x21")
            self.assertEqual(lcp[2], 1)
            local_id = lcp[3]
            length = struct.unpack("!H", lcp[4:6])[0]
            options = lcp[6:2 + length]

            def control(code, ident, payload=b""):
                return (
                    Ether(src=wan.remote_mac, dst=wan.local_mac, type=0x8864)
                    / PPPoE(sessionid=77)
                    / PPP(proto=0xC021)
                    / Raw(struct.pack("!BBH", code, ident, 4 + len(payload)) + payload)
                )

            # Incorrect identifier must not advance the local FSM.
            self.pg_send(wan, [control(2, (local_id + 1) & 0xff, options)])
            state = self.vapi.cli("show pppoe client discovery")
            self.assertNotIn("lcp Opened", state)
            peer_options = b"\x01\x04\x05\xd4"
            ack = self.send_and_expect(
                wan, [control(1, 101, peer_options)], wan
            )[0]
            self.assertEqual(
                bytes(ack[PPPoE].payload)[:10],
                b"\xc0\x21\x02\x65\x00\x08" + peer_options,
            )
            self.pg_send(wan, [control(2, local_id, options)])
            deadline = time.monotonic() + 2
            while time.monotonic() < deadline:
                state = self.vapi.cli("show pppoe client discovery")
                if "lcp Opened" in state:
                    break
                time.sleep(0.05)
            self.assertIn("PADS (PPP pending)", state)
            self.assertIn("session-id 77", state)
            self.assertIn("lcp Opened", state)
            self.assertNotIn("client-mode", self.vapi.cli("show pppoe session"))
        finally:
            self.vapi.cli(f"pppoe client discovery stop interface {wan.name}")


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
