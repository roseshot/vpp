# SPDX-License-Identifier: Apache-2.0
import unittest

from scapy.layers.l2 import Ether
from scapy.layers.ppp import PPPoE, PPP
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

            packet = (
                Ether(src=wan.remote_mac, dst=wan.local_mac)
                / PPPoE(sessionid=42)
                / PPP(proto=0x21)
                / IP(src="198.51.100.1", dst=lan.remote_ip4)
                / UDP(sport=1234, dport=5678)
            )
            received = self.send_and_expect(wan, [packet] * 5, lan)
            self.assertEqual(received[0][IP].dst, lan.remote_ip4)
            wrong = packet.copy()
            wrong[Ether].dst = other.local_mac
            self.send_and_assert_no_replies(other, [wrong] * 5)
        finally:
            self.vapi.cli(command + " del")
        self.assertNotIn("client-mode", self.vapi.cli("show pppoe session"))


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
