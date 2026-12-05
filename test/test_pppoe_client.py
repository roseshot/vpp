# SPDX-License-Identifier: Apache-2.0
import hashlib
import struct
import time
import unittest
from unittest import mock

from scapy.layers.l2 import Ether
from scapy.layers.ppp import PPPoE, PPPoED, PPP
from scapy.packet import Raw
from scapy.layers.inet import IP, UDP

from framework import VppTestCase
from vpp_sub_interface import VppDot1QSubint, VppDot1ADSubint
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
            self.addCleanup(pg.unconfig_ip4)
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

    def test_client_binary_api(self):
        """Binary API and CLI use the same configuration and runtime."""
        self.create_pg_interfaces(range(2))
        wan, other = self.pg_interfaces
        wan.admin_down()
        index = wan.sw_if_index
        self.vapi.pppoe_client_config(
            sw_if_index=index, is_add=True,
            echo_interval=10, echo_failures=3,
            username_len=9, username=b"test-user",
            password_len=11, password=b"test-secret",
            ac_name_len=7, ac_name=b"test-ac",
            service_name_len=8, service_name=b"internet", max_payload=1500,
            restart_time=2, max_configure=6, max_terminate=3, max_failure=4,
        )
        try:
            details = self.vapi.pppoe_client_dump(sw_if_index=index)
            self.assertEqual(len(details), 1)
            row = details[0]
            self.assertTrue(row.configured)
            self.assertFalse(row.runtime)
            self.assertEqual(row.network_sw_if_index, 0xffffffff)
            self.assertEqual(bytes(row.configured_ac_name)[:row.configured_ac_name_len],
                             b"test-ac")
            self.assertEqual(bytes(row.service_name)[:row.service_name_len], b"internet")
            self.assertEqual(row.requested_payload, 1500)
            self.assertEqual((row.restart_time, row.max_configure,
                              row.max_terminate, row.max_failure), (2, 6, 3, 4))
            self.assertFalse(hasattr(row, "password"))
            self.assertFalse(hasattr(row, "username"))
            self.assertEqual(self.vapi.pppoe_client_dump(
                sw_if_index=other.sw_if_index), [])
            self.vapi.want_pppoe_client_events(enable_disable=True, sw_if_index=index)
            self.addCleanup(self.vapi.want_pppoe_client_events, enable_disable=False)
            self.vapi.collect_events()
            self.vapi.pppoe_client_discover(sw_if_index=index)
            event = self.vapi.wait_for_event(2, "pppoe_client_event")
            self.assertEqual(event.sw_if_index, index)
            self.assertTrue(event.runtime)
            self.assertFalse(event.dial)
            row = self.vapi.pppoe_client_dump(sw_if_index=index)[0]
            self.assertTrue(row.runtime)
            self.assertFalse(row.dial)
            self.vapi.pppoe_client_discover(sw_if_index=index, stop=True)
            removed = self.vapi.wait_for_event(2, "pppoe_client_event")
            self.assertFalse(removed.runtime)
            self.assertGreater(removed.sequence, event.sequence)
            self.vapi.want_pppoe_client_events(enable_disable=False)
            self.vapi.pppoe_client_dial(
                sw_if_index=index, ac_name_len=8, ac_name=b"override"
            )
            row = self.vapi.pppoe_client_dump(sw_if_index=index)[0]
            self.assertTrue(row.dial)
            self.assertEqual(bytes(row.requested_ac_name)[:row.requested_ac_name_len],
                             b"override")
            self.assertIn("requested-ac-name 'override'",
                          self.vapi.cli("show pppoe client"))
            self.vapi.cli(f"pppoe client disconnect interface {wan.name}")
            self.assertFalse(self.vapi.pppoe_client_dump(sw_if_index=index)[0].runtime)
            self.vapi.pppoe_client_dial(sw_if_index=index)
            row = self.vapi.pppoe_client_dump(sw_if_index=index)[0]
            self.assertEqual(bytes(row.requested_ac_name)[:row.requested_ac_name_len],
                             b"test-ac")
            self.vapi.pppoe_client_disconnect(sw_if_index=index)
        finally:
            rows = self.vapi.pppoe_client_dump(sw_if_index=index)
            if rows and rows[0].runtime:
                if rows[0].dial:
                    self.vapi.pppoe_client_disconnect(sw_if_index=index)
                else:
                    self.vapi.pppoe_client_discover(sw_if_index=index, stop=True)
            self.vapi.pppoe_client_config(sw_if_index=index, is_add=False)
        self.assertEqual(self.vapi.pppoe_client_dump(sw_if_index=index), [])

    def test_client_timer_field_widths(self):
        """Existing API accepts timer values beyond the former policy caps."""
        self.create_pg_interfaces(range(1))
        wan = self.pg0
        wan.admin_down()
        self.vapi.pppoe_client_config(
            sw_if_index=wan.sw_if_index, is_add=True,
            echo_interval=3601, echo_failures=3, restart_time=61,
        )
        try:
            row = self.vapi.pppoe_client_dump(sw_if_index=wan.sw_if_index)[0]
            self.assertEqual(row.echo_interval, 3601)
            self.assertEqual(row.restart_time, 61)
        finally:
            self.vapi.pppoe_client_config(sw_if_index=wan.sw_if_index, is_add=False)

    def test_client_configuration(self):
        """Configuration does not dial and is retained by disconnect."""
        self.create_pg_interfaces(range(1))
        wan = self.pg0
        # Keep the access interface down; no packets should be emitted.
        wan.admin_down()
        cfg = f"set pppoe client interface {wan.name}"
        self.vapi.cli(cfg + " username test-user password test-secret ac-name test-ac")
        try:
            show = f"show pppoe client interface {wan.name} verbose"
            state = self.vapi.cli(show)
            self.assertIn("state Configured", state)
            self.assertIn("configured-ac-name 'test-ac'", state)
            self.assertNotIn("test-secret", state)
            self.assertNotIn(wan.name, self.vapi.cli("show pppoe client discovery"))
            self.assertNotIn(wan.name, self.vapi.cli("show pppoe client statistics"))
            self.vapi.cli(f"pppoe client dial interface {wan.name} ac-name override")
            state = self.vapi.cli(show)
            self.assertIn("requested-ac-name 'override'", state)
            self.assertIn("configured-ac-name 'test-ac'", state)
            self.vapi.cli(f"pppoe client disconnect interface {wan.name}")
            self.assertIn("state Configured", self.vapi.cli(show))
            self.vapi.cli(f"pppoe client dial interface {wan.name}")
            self.assertIn("requested-ac-name 'test-ac'", self.vapi.cli(show))
            self.vapi.cli(f"pppoe client disconnect interface {wan.name}")
        finally:
            state = self.vapi.cli(f"show pppoe client interface {wan.name}")
            if wan.name in state and "state Configured" not in state:
                self.vapi.cli(f"pppoe client disconnect interface {wan.name}")
            self.vapi.cli(cfg + " del")
        self.assertNotIn(wan.name, self.vapi.cli("show pppoe client"))

    def test_vlan_discovery(self):
        """PADI/PADO/PADR on exact dot1q and dot1ad subinterfaces."""
        self.create_pg_interfaces(range(1))
        wan = self.pg0
        wan.admin_up()
        for sub in (VppDot1QSubint(self, wan, 100),
                    VppDot1ADSubint(self, wan, 200, 200, 300)):
            sub.admin_up()
            try:
                self.pg_enable_capture(self.pg_interfaces)
                self.vapi.pppoe_client_dial(sw_if_index=sub.sw_if_index)
                padi = wan.get_capture(1, timeout=2)[0]
                sub.remove_dot1_layer(padi)
                self.assertEqual(padi[PPPoED].code, 0x09)
                token = self.find_tag(padi, 0x0103)
                offer = (
                    Ether(src=wan.remote_mac, dst=wan.local_mac, type=0x8863)
                    / PPPoED(code=0x07, sessionid=0)
                    / Raw(self.tag(0x0101) + self.tag(0x0103, token)
                          + self.tag(0x0102, b"vlan-ac"))
                )
                padr = self.send_and_expect(wan, [sub.add_dot1_layer(offer)], wan)[0]
                sub.remove_dot1_layer(padr)
                self.assertEqual(padr[PPPoED].code, 0x19)
                row = self.vapi.pppoe_client_dump(sw_if_index=sub.sw_if_index)[0]
                self.assertTrue(row.dial)
                self.assertEqual(bytes(row.ac_name)[:row.ac_name_len], b"vlan-ac")
                pads = (
                    Ether(src=wan.remote_mac, dst=wan.local_mac, type=0x8863)
                    / PPPoED(code=0x65, sessionid=77)
                    / Raw(self.tag(0x0101) + self.tag(0x0103, token))
                )
                req = self.send_and_expect(wan, [sub.add_dot1_layer(pads)], wan)[0]
                sub.remove_dot1_layer(req)
                self.assertEqual(req[PPPoE].sessionid, 77)
                self.assertEqual(bytes(req[PPPoE].payload)[:2], b"\xc0\x21")
            finally:
                if self.vapi.pppoe_client_dump(sw_if_index=sub.sw_if_index):
                    self.vapi.pppoe_client_disconnect(sw_if_index=sub.sw_if_index)
                sub.admin_down()
                sub.remove_vpp_config()

    def test_same_access_instances(self):
        """Two native dials on one access have isolated Host-Uniq and SID."""
        self.create_pg_interfaces(range(1))
        wan = self.pg0
        wan.admin_up()
        dial = f"pppoe client dial interface {wan.name}"
        show = f"show pppoe client interface {wan.name}"
        try:
            self.pg_enable_capture(self.pg_interfaces)
            self.vapi.cli(dial)
            token0 = self.find_tag(wan.get_capture(1, timeout=2)[0], 0x0103)
            self.pg_enable_capture(self.pg_interfaces)
            self.vapi.pppoe_client_dial(
                sw_if_index=wan.sw_if_index, instance=1
            )
            token1 = self.find_tag(wan.get_capture(1, timeout=2)[0], 0x0103)
            self.assertNotEqual(token0, token1)

            def discovery(code, token, sid=0):
                tags = self.tag(0x0101) + self.tag(0x0103, token)
                if code == 7:
                    tags += self.tag(0x0102, b"shared-ac")
                return (Ether(src=wan.remote_mac, dst=wan.local_mac, type=0x8863)
                        / PPPoED(code=code, sessionid=sid) / Raw(tags))

            for token, sid in ((token0, 77), (token1, 78)):
                padr = self.send_and_expect(wan, [discovery(7, token)], wan)[0]
                self.assertEqual(padr[PPPoED].code, 0x19)
                self.assertEqual(self.find_tag(padr, 0x0103), token)
                req = self.send_and_expect(
                    wan, [discovery(0x65, token, sid)], wan
                )[0]
                self.assertEqual(req[PPPoE].sessionid, sid)
            self.assertIn("session-id 77", self.vapi.cli(show + " instance 0"))
            self.assertIn("session-id 78", self.vapi.cli(show + " instance 1"))
            rows = self.vapi.pppoe_client_dump(sw_if_index=wan.sw_if_index)
            self.assertEqual({r.instance: r.session_id for r in rows},
                             {0: 77, 1: 78})
            rows = self.vapi.pppoe_client_dump(
                sw_if_index=wan.sw_if_index, instance=1
            )
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0].session_id, 78)
            padt = (Ether(src=wan.remote_mac, dst=wan.local_mac, type=0x8863)
                    / PPPoED(code=0xA7, sessionid=77))
            padi = self.send_and_expect(wan, [padt], wan)[0]
            self.assertEqual(padi[PPPoED].code, 0x09)
            self.assertIn("session-id 0", self.vapi.cli(show + " instance 0"))
            self.assertIn("session-id 78", self.vapi.cli(show + " instance 1"))
            rows = self.vapi.pppoe_client_dump(sw_if_index=wan.sw_if_index)
            self.assertEqual({r.instance: r.session_id for r in rows},
                             {0: 0, 1: 78})
        finally:
            wan.admin_down()
            for instance in (0, 1):
                if "session-id" in self.vapi.cli(show + f" instance {instance}"):
                    self.vapi.pppoe_client_disconnect(
                        sw_if_index=wan.sw_if_index, instance=instance
                    )

    def test_instance_api_filters(self):
        """Configuration, probe offers and events are scoped by instance."""
        self.create_pg_interfaces(range(1))
        wan = self.pg0
        index = wan.sw_if_index
        wan.admin_down()
        instances = (1, 2)
        try:
            for instance in instances:
                name = f"ac-{instance}".encode()
                self.vapi.pppoe_client_config(
                    sw_if_index=index, instance=instance, is_add=True,
                    echo_interval=0, echo_failures=3,
                    ac_name_len=len(name), ac_name=name,
                )
            rows = self.vapi.pppoe_client_dump(sw_if_index=index)
            self.assertEqual({r.instance for r in rows}, set(instances))
            self.assertTrue(all(r.configured and not r.runtime for r in rows))
            for instance in instances:
                row = self.vapi.pppoe_client_dump(
                    sw_if_index=index, instance=instance
                )[0]
                self.assertEqual(bytes(row.configured_ac_name)[:row.configured_ac_name_len],
                                 f"ac-{instance}".encode())

            self.vapi.want_pppoe_client_events(
                enable_disable=True, sw_if_index=index, instance=2
            )
            self.vapi.collect_events()
            self.vapi.pppoe_client_discover(sw_if_index=index, instance=1)
            self.vapi.pppoe_client_discover(sw_if_index=index, instance=2)
            event = self.vapi.wait_for_event(2, "pppoe_client_event")
            self.assertEqual((event.sw_if_index, event.instance), (index, 2))
            self.assertTrue(event.runtime)
            self.vapi.pppoe_client_discover(
                sw_if_index=index, instance=1, stop=True
            )
            self.vapi.pppoe_client_discover(
                sw_if_index=index, instance=2, stop=True
            )
            event = self.vapi.wait_for_event(2, "pppoe_client_event")
            self.assertEqual(event.instance, 2)
            self.assertFalse(event.runtime)
            self.vapi.want_pppoe_client_events(enable_disable=False)

            wan.admin_up()
            self.pg_enable_capture(self.pg_interfaces)
            for instance in instances:
                self.vapi.pppoe_client_discover(sw_if_index=index, instance=instance)
            packets = wan.get_capture(2, timeout=2)
            tokens = [self.find_tag(packet, 0x0103) for packet in packets]
            self.assertNotEqual(*tokens)
            for token in tokens:
                offer = (
                    Ether(src=wan.remote_mac, dst=wan.local_mac, type=0x8863)
                    / PPPoED(code=7, sessionid=0)
                    / Raw(self.tag(0x0101) + self.tag(0x0103, token)
                          + self.tag(0x0102, b"shared-ac"))
                )
                self.send_and_assert_no_replies(wan, [offer], timeout=0.2)
            offers = self.vapi.pppoe_client_offer_dump(sw_if_index=index)
            self.assertEqual({r.instance for r in offers}, set(instances))
            self.assertEqual(len(self.vapi.pppoe_client_offer_dump(
                sw_if_index=index, instance=1)), 1)
        finally:
            self.vapi.want_pppoe_client_events(enable_disable=False)
            for instance in instances:
                rows = self.vapi.pppoe_client_dump(
                    sw_if_index=index, instance=instance
                )
                if rows and rows[0].runtime:
                    self.vapi.pppoe_client_discover(
                        sw_if_index=index, instance=instance, stop=True
                    )
                if rows and rows[0].configured:
                    self.vapi.pppoe_client_config(
                        sw_if_index=index, instance=instance, is_add=False
                    )

    def test_concurrent_vlan_clients(self):
        """Concurrent discovery on one physical port isolates VLAN clients."""
        self.create_pg_interfaces(range(1))
        wan = self.pg0
        wan.admin_up()
        subs = [VppDot1QSubint(self, wan, vlan) for vlan in (101, 102)]
        try:
            for sub in subs:
                sub.admin_up()
            self.pg_enable_capture(self.pg_interfaces)
            for sub in subs:
                self.vapi.pppoe_client_discover(sw_if_index=sub.sw_if_index)
            packets = wan.get_capture(2, timeout=2)
            tokens = {}
            for packet in packets:
                vlan = packet[1].vlan
                self.assertIn(vlan, (101, 102))
                subs[vlan - 101].remove_dot1_layer(packet)
                self.assertEqual(packet[PPPoED].code, 0x09)
                tokens[vlan] = self.find_tag(packet, 0x0103)
            self.assertEqual(set(tokens), {101, 102})
            self.assertNotEqual(tokens[101], tokens[102])
            for vlan, sub in zip((101, 102), subs):
                offer = (
                    Ether(src=wan.remote_mac, dst=wan.local_mac, type=0x8863)
                    / PPPoED(code=0x07, sessionid=0)
                    / Raw(self.tag(0x0101) + self.tag(0x0103, tokens[vlan])
                          + self.tag(0x0102, b"shared-ac"))
                )
                self.send_and_assert_no_replies(
                    wan, [sub.add_dot1_layer(offer)], timeout=0.2
                )
                self.assertEqual(len(self.vapi.pppoe_client_offer_dump(
                    sw_if_index=sub.sw_if_index)), 1)
            self.vapi.pppoe_client_discover(sw_if_index=subs[0].sw_if_index,
                                          stop=True)
            self.assertEqual(len(self.vapi.pppoe_client_offer_dump(
                sw_if_index=subs[1].sw_if_index)), 1)
        finally:
            for sub in subs:
                if self.vapi.pppoe_client_dump(sw_if_index=sub.sw_if_index):
                    self.vapi.pppoe_client_discover(sw_if_index=sub.sw_if_index,
                                                  stop=True)
                sub.admin_down()
                sub.remove_vpp_config()

    def test_multiple_ac_offers(self):
        """A probe records multiple ACs and dial reuses a matching non-first offer."""
        self.create_pg_interfaces(range(1))
        wan = self.pg0
        wan.admin_up()
        self.pg_enable_capture(self.pg_interfaces)
        index = wan.sw_if_index
        self.vapi.pppoe_client_discover(sw_if_index=index)
        try:
            token = self.find_tag(wan.get_capture(1, timeout=2)[0], 0x0103)
            def offer(mac, name):
                return (Ether(src=mac, dst=wan.local_mac, type=0x8863)
                        / PPPoED(code=0x07, sessionid=0)
                        / Raw(self.tag(0x0101) + self.tag(0x0103, token)
                              + self.tag(0x0102, name)
                              + self.tag(0x0104, name)))
            mac2 = "02:00:00:00:00:fe"
            first = offer(wan.remote_mac, b"first")
            second = offer(mac2, b"second")
            self.send_and_assert_no_replies(wan, [first, second, second], timeout=0.2)
            state = self.vapi.cli("show pppoe client discovery")
            self.assertIn("ac-name 'first'", state)
            self.assertEqual(state.count("ac-name 'second'"), 1)
            rows = self.vapi.pppoe_client_offer_dump(sw_if_index=index)
            self.assertEqual(len(rows), 2)
            self.assertEqual(
                [bytes(row.ac_name)[:row.ac_name_len] for row in rows],
                [b"first", b"second"],
            )
            self.assertFalse(any(row.expired for row in rows))
            self.pg_enable_capture(self.pg_interfaces)
            self.vapi.pppoe_client_dial(sw_if_index=index,
                                       ac_name_len=6, ac_name=b"second")
            padr = wan.get_capture(1, timeout=2)[0]
            self.assertEqual(padr[PPPoED].code, 0x19)
            self.assertEqual(padr[Ether].dst, mac2)
            self.assertEqual(self.find_tag(padr, 0x0103), token)
            self.assertEqual(self.find_tag(padr, 0x0104), b"second")
            self.assertEqual(self.vapi.pppoe_client_offer_dump(sw_if_index=index), [])
        finally:
            rows = self.vapi.pppoe_client_dump(sw_if_index=index)
            if rows:
                if rows[0].dial:
                    self.vapi.pppoe_client_disconnect(sw_if_index=index)
                else:
                    self.vapi.pppoe_client_discover(sw_if_index=index, stop=True)

    def test_native_discovery(self):
        """Probe without allocating a session, then explicitly dial"""
        self.native_discovery(probe=True)

    def test_dial_ac_selection(self):
        """An explicit selector rejects unrelated offers, including cached ones"""
        self.create_pg_interfaces(range(1))
        wan = self.pg0
        wan.admin_up()
        self.pg_enable_capture(self.pg_interfaces)
        probe = f"pppoe client discover interface {wan.name}"
        dial = (
            f"pppoe client dial interface {wan.name} "
            f"ac-name target-ac ac-mac {wan.remote_mac}"
        )
        self.vapi.cli(probe)
        try:
            padi = wan.get_capture(1, timeout=2)[0]
            token = self.find_tag(padi, 0x0103)

            def offer(name, mac, host):
                return (
                    Ether(src=mac, dst=wan.local_mac, type=0x8863)
                    / PPPoED(code=0x07, sessionid=0)
                    / Raw(self.tag(0x0101) + self.tag(0x0103, host)
                          + self.tag(0x0102, name)
                          + self.tag(0x0104, b"cookie-" + name))
                )

            self.send_and_assert_no_replies(
                wan, [offer(b"other-ac", wan.remote_mac, token)], timeout=0.2
            )
            self.assertIn("ac-name 'other-ac'",
                          self.vapi.cli("show pppoe client discovery"))
            self.pg_enable_capture(self.pg_interfaces)
            self.vapi.cli(dial)
            fresh = wan.get_capture(1, timeout=2)[0]
            self.assertEqual(fresh[PPPoED].code, 0x09)
            token2 = self.find_tag(fresh, 0x0103)
            self.assertNotEqual(token, token2)

            wrong_name = offer(b"other-ac", wan.remote_mac, token2)
            wrong_mac = offer(b"target-ac", "02:00:00:00:00:fe", token2)
            good = offer(b"target-ac", wan.remote_mac, token2)
            padr = self.send_and_expect(
                wan, [wrong_name, wrong_mac, good], wan, n_rx=1
            )[0]
            self.assertEqual(padr[PPPoED].code, 0x19)
            self.assertEqual(padr[Ether].dst.lower(), wan.remote_mac.lower())
            self.assertEqual(self.find_tag(padr, 0x0104), b"cookie-target-ac")
            state = self.vapi.cli("show pppoe client")
            self.assertIn("ac-name 'target-ac' selection explicit", state)
            self.assertIn("requested-ac-name 'target-ac'", state)
            stats = self.vapi.cli(f"show pppoe client statistics interface {wan.name}")
            self.assertIn("padr-tx 1", stats)
        finally:
            if wan.name in self.vapi.cli("show pppoe client"):
                self.vapi.cli(f"pppoe client disconnect interface {wan.name}")
            elif wan.name in self.vapi.cli("show pppoe client discovery"):
                self.vapi.cli(f"pppoe client discover interface {wan.name} stop")

    def test_native_pap(self):
        """Discovery, LCP and PAP authentication"""
        self.native_discovery(0xC023)

    def test_native_pap_empty_password(self):
        """PAP permits a zero-length password in the existing API layout."""
        self.native_discovery(0xC023, pap_empty_password=True)

    def test_native_chap(self):
        """Discovery, LCP and CHAP-MD5 (requires a VNET MD5 engine)"""
        self.native_discovery(0xC223)

    def test_graceful_disconnect(self):
        """Local close waits for matching Terminate-Ack, then releases session."""
        self.native_discovery(termination="local")

    def test_graceful_disconnect_timeout(self):
        """Local close retries then releases session when the peer is silent."""
        self.native_discovery(termination="timeout")

    def test_peer_terminate(self):
        """Peer close withdraws forwarding and acknowledges retransmissions."""
        self.native_discovery(termination="peer")

    def test_lcp_option_fallback(self):
        """Reject local MRU and Magic options, then negotiate an empty request."""
        self.native_discovery(lcp_options="reject")

    def test_lcp_option_nak(self):
        """Negotiate replacement magic, reject invalid replies and bound Naks."""
        self.native_discovery(lcp_options="nak")

    def test_ncp_family_lifecycle(self):
        """IPCP renegotiation and IPv6CP termination preserve the PPP session."""
        self.native_discovery(ncp_lifecycle=True)

    def test_named_service(self):
        """Accept only the requested Service-Name through PADO and PADS."""
        self.native_discovery(service_name=b"test-service")

    def test_wildcard_service(self):
        """A wildcard PADR accepts a named service in PADS."""
        self.native_discovery(wildcard_service=True)

    def test_protocol_reject_ipv4(self):
        """Protocol-Reject withdraws IPv4 but preserves IPv6."""
        self.native_discovery(rejected_protocol=0x0021)

    def test_protocol_reject_ipv6(self):
        """Protocol-Reject withdraws IPv6 but preserves IPv4."""
        self.native_discovery(rejected_protocol=0x0057)

    def test_protocol_reject_lcp(self):
        """A rejected LCP must be torn down with PADT, not LCP."""
        self.native_discovery(rejected_protocol=0xC021)

    def test_ncp_terminate_ack(self):
        """Unsolicited Terminate-Ack resynchronizes one NCP."""
        self.native_discovery(ncp_term_ack=True)

    def test_lcp_control_mru(self):
        """LCP Code-Reject uses the discovery MRU even after a small MRU."""
        self.native_discovery(control_mru=True)

    def test_ipv6cp_missing_iid_recovery(self):
        """A stopped IPv6CP can recover on the same PPP session."""
        self.native_discovery(iid_recovery=True)

    def test_ipv6cp_iid_collision(self):
        """A colliding IID is NAKed with a distinct nonzero local IID."""
        self.native_discovery(iid_collision=True)

    def test_jumbo_mru_probe(self):
        """MRU-sized Echo confirms a 1500-byte transmit path."""
        self.native_discovery(jumbo=True)

    def test_variable_mru_probe(self):
        """RFC 4638 accepts a supported payload other than 1500."""
        self.native_discovery(jumbo=True, jumbo_mru=1600)

    def test_chained_jumbo_mru_probe(self):
        """A 9000-byte Echo traverses chained control-plane buffers."""
        self.native_discovery(jumbo=True, jumbo_mru=9000)

    def test_jumbo_mru_default(self):
        """Discovery does not change the default PPP MRU without LCP MRU."""
        self.native_discovery(jumbo=True, jumbo_mru=4096,
                              lcp_options="reject", peer_default_mru=True)

    def test_jumbo_mru_fallback(self):
        """A failed jumbo Echo falls back to a 1492-byte transmit cap."""
        self.native_discovery(jumbo=True, jumbo_fallback=True)

    def test_jumbo_echo_reject(self):
        """Echo Code-Reject disables probing and retains a safe MTU."""
        self.native_discovery(jumbo=True, jumbo_reject=True)

    def test_lcp_small_mru_and_appended_nak(self):
        """Accept a 64-byte MRU proposal and ignore appended Nak options."""
        self.native_discovery(lcp_options="small-mru")

    def test_lcp_restart_counter(self):
        """Valid Naks do not consume the retransmission budget."""
        self.native_discovery(lcp_options="counter")

    def test_chained_pppoe_padding(self):
        """Trim the declared PPP payload across multiple VLIB buffers."""
        self.native_discovery(chain_padding=True)

    def test_persistent_redial(self):
        """Retain interface and static route across replacement session ID."""
        self.native_discovery(redial=True)

    def native_discovery(self, auth=0, probe=False, termination="padt",
                         lcp_options="default", ncp_lifecycle=False,
                         service_name=b"", redial=False,
                         wildcard_service=False, rejected_protocol=0,
                         ncp_term_ack=False, control_mru=False,
                         iid_collision=False, jumbo=False,
                         jumbo_fallback=False, jumbo_reject=False,
                         chain_padding=False, jumbo_mru=1500,
                         peer_default_mru=False, pap_empty_password=False,
                         iid_recovery=False):
        self.create_pg_interfaces(range(2))
        wan, lan = self.pg_interfaces
        wan.admin_up()
        lan.admin_up()
        lan.config_ip4()
        self.addCleanup(lan.unconfig_ip4)
        lan.resolve_arp()
        self.pg_enable_capture(self.pg_interfaces)
        start = f"pppoe client dial interface {wan.name}"
        config_cmd = f"set pppoe client interface {wan.name} echo-interval 0"
        if jumbo:
            self.vapi.cli(f"set interface mtu {jumbo_mru + 8} {wan.name}")
            wan.set_l3_mtu(jumbo_mru + 8)
            config_cmd = (f"set pppoe client interface {wan.name} "
                          f"max-payload {jumbo_mru} echo-interval 3600 echo-failures 1")
        mru = jumbo_mru if jumbo else 1492
        max_payload_tag = self.tag(0x0120, struct.pack("!H", mru)) if jumbo else b""
        if service_name:
            config_cmd += " service-name " + service_name.decode("ascii")
        if auth:
            config_cmd += " username test-user"
            if not pap_empty_password:
                config_cmd += " password test-secret"
        if probe:
            self.vapi.cli(f"pppoe client discover interface {wan.name}")
        else:
            self.vapi.cli(config_cmd)
            self.vapi.cli(start)
        try:
            padi = wan.get_capture(1, timeout=2)[0]
            self.assertEqual(padi[PPPoED].code, 0x09)
            token = self.find_tag(padi, 0x0103)
            self.assertEqual(self.find_tag(padi, 0x0101), service_name)
            if jumbo:
                self.assertEqual(self.find_tag(padi, 0x0120), struct.pack("!H", mru))
            service = self.tag(0x0101, service_name)
            host = self.tag(0x0103, token)
            cookie = b"test-cookie"
            relay = b"test-relay"
            pado = (
                Ether(src=wan.remote_mac, dst=wan.local_mac, type=0x8863)
                / PPPoED(code=0x07, sessionid=0)
                / Raw(
                    service + host + self.tag(0x0102, b"test-ac")
                    + self.tag(0x0104, cookie) + self.tag(0x0110, relay)
                    + max_payload_tag
                )
            )
            if service_name:
                wrong = (Ether(src=wan.remote_mac, dst=wan.local_mac, type=0x8863)
                         / PPPoED(code=0x07, sessionid=0)
                         / Raw(self.tag(0x0101, b"wrong") + host
                               + self.tag(0x0102, b"test-ac")))
                self.send_and_assert_no_replies(wan, [wrong], timeout=0.2)
            if probe:
                # A PADO alone must not trigger PADR or PPP negotiation.
                self.send_and_assert_no_replies(wan, [pado])
                state = self.vapi.cli("show pppoe client discovery")
                self.assertIn("state Offer", state)
                self.assertIn("ac-name 'test-ac'", state)
                self.assertIn(wan.remote_mac.lower(), state.lower())
                self.assertNotIn(wan.name, self.vapi.cli("show pppoe client"))
                self.assertNotIn("client-mode", self.vapi.cli("show pppoe session"))
                self.pg_enable_capture(self.pg_interfaces)
                self.vapi.cli(config_cmd)
                self.vapi.cli(start)
                padr = wan.get_capture(1, timeout=2)[0]
                self.assertNotIn(wan.name,
                                 self.vapi.cli("show pppoe client discovery"))
            else:
                padr = self.send_and_expect(wan, [pado], wan)[0]
            self.assertEqual(padr[PPPoED].code, 0x19)
            self.assertIn("ac-name 'test-ac' selection auto",
                          self.vapi.cli("show pppoe client"))
            self.assertEqual(self.find_tag(padr, 0x0103), token)
            self.assertEqual(self.find_tag(padr, 0x0104), cookie)
            self.assertEqual(self.find_tag(padr, 0x0110), relay)
            self.assertEqual(self.find_tag(padr, 0x0101), service_name)
            pads = (
                Ether(src=wan.remote_mac, dst=wan.local_mac, type=0x8863)
                / PPPoED(code=0x65, sessionid=77)
                / Raw((self.tag(0x0101, b"accepted-service")
                       if wildcard_service else service)
                      + host + self.tag(0x0110, relay) + max_payload_tag)
            )
            if service_name:
                for invalid in (self.tag(0x0101, b"wrong"), service + service):
                    wrong = (Ether(src=wan.remote_mac, dst=wan.local_mac, type=0x8863)
                             / PPPoED(code=0x65, sessionid=77)
                             / Raw(invalid + host))
                    self.send_and_assert_no_replies(wan, [wrong], timeout=0.2)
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

            session_id = 77

            def control(code, ident, payload=b""):
                return (
                    Ether(src=wan.remote_mac, dst=wan.local_mac, type=0x8864)
                    / PPPoE(sessionid=session_id)
                    / PPP(proto=0xC021)
                    / Raw(struct.pack("!BBH", code, ident, 4 + len(payload)) + payload)
                )

            # RUC during Req-Sent must not alter the outstanding Configure ID.
            unknown_lcp = control(99, 98, b"unknown")
            code_reject = self.send_and_expect(wan, [unknown_lcp], wan)[0]
            rejected = bytes(code_reject[PPPoE].payload)
            original = bytes(unknown_lcp[PPPoE].payload)[2:]
            self.assertEqual(rejected[:3], b"\xc0\x21\x07")
            self.assertEqual(struct.unpack("!H", rejected[4:6])[0], 4 + len(original))
            self.assertEqual(rejected[6:6 + len(original)], original)

            self.assertEqual(options[:4], b"\x01\x04" + struct.pack("!H", mru))
            self.assertEqual(options[4:6], b"\x05\x06")
            self.assertEqual(len(options), 10)
            local_magic = options[6:10]
            self.assertNotEqual(local_magic, b"\0" * 4)

            if lcp_options == "reject":
                bad = options[:6] + struct.pack("!I",
                    struct.unpack("!I", local_magic)[0] ^ 1)
                self.send_and_assert_no_replies(wan, [control(4, local_id, bad)],
                                                timeout=0.2)
                packet = self.send_and_expect(
                    wan, [control(4, local_id, options)], wan
                )[0]
                payload = bytes(packet[PPPoE].payload)
                self.assertEqual(payload[:3], b"\xc0\x21\x01")
                self.assertNotEqual(payload[3], local_id)
                self.assertEqual(payload[4:6], b"\x00\x04")
                local_id, options, local_magic = payload[3], b"", b"\0" * 4
            elif lcp_options == "small-mru":
                # Restore the normal MRU before opening either NCP.
                small = b"\x01\x04" + struct.pack("!H", 64)
                normal = b"\x01\x04" + struct.pack("!H", mru)
                for nak, expected in ((small, small),
                                      (b"\x63\x02", small),
                                      (normal, normal)):
                    packet = self.send_and_expect(
                        wan, [control(3, local_id, nak)], wan)[0]
                    payload = bytes(packet[PPPoE].payload)
                    self.assertEqual(payload[:3], b"\xc0\x21\x01")
                    self.assertNotEqual(payload[3], local_id)
                    self.assertEqual(payload[6:10], expected)
                    local_id, options = payload[3], payload[6:16]
                peer_small = control(1, 89, small)
                packet = self.send_and_expect(wan, [peer_small], wan)[0]
                self.assertEqual(bytes(packet[PPPoE].payload)[:10],
                                 b"\xc0\x21\x02\x59\x00\x08" + small)
            elif lcp_options == "counter":
                # More valid replies than Max-Configure must not exhaust the
                # retransmission counter; keep the final MRU at 1492.
                for idx in range(12):
                    value = 1400 if idx % 2 == 0 else 1492
                    nak = b"\x01\x04" + struct.pack("!H", value)
                    response = self.send_and_expect(
                        wan, [control(3, local_id, nak)], wan
                    )[0]
                    payload = bytes(response[PPPoE].payload)
                    self.assertEqual(payload[:3], b"\xc0\x21\x01")
                    self.assertNotEqual(payload[3], local_id)
                    self.assertEqual(payload[6:10], nak)
                    local_id, options = payload[3], payload[6:16]
            elif lcp_options == "nak":
                for ident, magic in ((90, b"\0" * 4), (91, local_magic)):
                    req_opt = b"\x05\x06" + magic
                    packet = self.send_and_expect(
                        wan, [control(1, ident, req_opt)], wan
                    )[0]
                    payload = bytes(packet[PPPoE].payload)
                    self.assertEqual(payload[:4], b"\xc0\x21\x03" + bytes([ident]))
                    self.assertEqual(payload[6:8], b"\x05\x06")
                    self.assertNotIn(payload[8:12], (magic, local_magic, b"\0" * 4))
                # Use the last peer Nak suggestion to exercise regeneration.
                nak = b"\x01\x04\x05\x78\x05\x06" + payload[8:12]
                packet = self.send_and_expect(
                    wan, [control(3, local_id, nak)], wan
                )[0]
                response = bytes(packet[PPPoE].payload)
                self.assertEqual(response[:3], b"\xc0\x21\x01")
                self.assertNotEqual(response[3], local_id)
                self.assertEqual(response[6:12], nak[:6])
                self.assertNotIn(response[12:16],
                                 (nak[6:10], local_magic, b"\0" * 4))
                local_id, options = response[3], response[6:16]
                local_magic = options[6:10]
                # Five consecutive Naks exhaust Max-Failure.
                bad_mru = b"\x01\x04\xff\xff"
                for ident in range(92, 96):
                    packet = self.send_and_expect(
                        wan, [control(1, ident, bad_mru)], wan
                    )[0]
                    payload = bytes(packet[PPPoE].payload)
                    self.assertEqual(payload[:3],
                                     b"\xc0\x21" + bytes([3 if ident < 95 else 4]))
                    if ident == 95:
                        self.assertEqual(payload[6:10], bad_mru)

            # Incorrect identifier must not advance the local FSM.
            self.pg_send(wan, [control(2, (local_id + 1) & 0xff, options)])
            state = self.vapi.cli("show pppoe client")
            self.assertNotIn("lcp Opened", state)
            peer_magic = struct.pack("!I",
                (struct.unpack("!I", local_magic)[0] % 0xffffffff) + 1)
            peer_options = (b"\x01\x04" + struct.pack(
                "!H", 1280 if control_mru else mru
            ) + b"\x05\x06" + peer_magic)
            if peer_default_mru:
                peer_options = peer_options[4:]
            if auth == 0xC023:
                peer_options += b"\x03\x04\xc0\x23"
            elif auth == 0xC223:
                peer_options += b"\x03\x05\xc2\x23\x05"
            ack = self.send_and_expect(
                wan, [control(1, 101, peer_options)], wan
            )[0]
            self.assertEqual(
                bytes(ack[PPPoE].payload)[:6 + len(peer_options)],
                b"\xc0\x21" + struct.pack("!BBH", 2, 101, 4 + len(peer_options))
                + peer_options,
            )
            local_ack = control(2, local_id, options)
            def auth_packet(code, ident, body=b""):
                return (
                    Ether(src=wan.remote_mac, dst=wan.local_mac, type=0x8864)
                    / PPPoE(sessionid=77)
                    / PPP(proto=auth)
                    / Raw(struct.pack("!BBH", code, ident, 4 + len(body)) + body)
                )
            if auth == 0xC023:
                request = self.send_and_expect(wan, [local_ack], wan)[0]
                payload = bytes(request[PPPoE].payload)
                self.assertEqual(payload[:3], b"\xc0\x23\x01")
                expected_auth = (b"\x09test-user\x00" if pap_empty_password
                                 else b"\x09test-user\x0btest-secret")
                self.assertEqual(payload[6:6 + len(expected_auth)], expected_auth)
                # Drop the first request's reply: RFC 1334 requires a new ID.
                self.pg_enable_capture(self.pg_interfaces)
                retry = wan.get_capture(1, timeout=5)[0]
                retry_payload = bytes(retry[PPPoE].payload)
                self.assertEqual(retry_payload[:3], b"\xc0\x23\x01")
                self.assertNotEqual(retry_payload[3], payload[3])
                self.assertEqual(retry_payload[4:], payload[4:])
                auth_done = auth_packet(2, retry_payload[3], b"\x00")
            elif auth == 0xC223:
                self.pg_send(wan, [local_ack])
                challenge = b"test-challenge"
                ident = 13
                request = auth_packet(
                    1, ident, bytes([len(challenge)]) + challenge + b"ac"
                )
                reply = self.send_and_expect(wan, [request], wan)[0]
                payload = bytes(reply[PPPoE].payload)
                digest = hashlib.md5(
                    bytes([ident]) + b"test-secret" + challenge
                ).digest()
                self.assertEqual(payload[:4], b"\xc2\x23\x02\x0d")
                self.assertEqual(payload[6:23], b"\x10" + digest)
                self.assertEqual(payload[23:32], b"test-user")
                auth_done = auth_packet(3, ident, b"OK")
            else:
                auth_done = local_ack
            if jumbo:
                negotiated_mru = 1500 if peer_default_mru else mru
                probe_pkt = self.send_and_expect(wan, [auth_done], wan, n_rx=1)[0]
                payload = bytes(probe_pkt[PPPoE].payload)
                self.assertEqual(payload[:3], b"\xc0\x21\x09")
                self.assertEqual(struct.unpack("!H", payload[4:6])[0], negotiated_mru)
                pending = self.vapi.pppoe_client_dump(sw_if_index=wan.sw_if_index)[0]
                self.assertFalse(pending.ip4_up or pending.ip6_up)
                if jumbo_fallback:
                    self.pg_enable_capture(self.pg_interfaces)
                    probe_pkt = wan.get_capture(1, timeout=5)[0]
                    payload = bytes(probe_pkt[PPPoE].payload)
                    self.assertEqual(payload[:3], b"\xc0\x21\x09")
                    self.assertEqual(struct.unpack("!H", payload[4:6])[0], 1492)
                if jumbo_reject:
                    auth_done = control(7, 115, payload[2:100])
                else:
                    auth_done = control(10, payload[3], peer_magic + payload[10:])
            ncp_packets = self.send_and_expect(wan, [auth_done], wan, n_rx=2)
            requests = {
                struct.unpack("!H", bytes(pkt[PPPoE].payload)[:2])[0]:
                bytes(pkt[PPPoE].payload)
                for pkt in ncp_packets
            }
            self.assertEqual(set(requests), {0x8021, 0x8057})

            def ncp_packet(protocol, code, ident, body=b""):
                return (
                    Ether(src=wan.remote_mac, dst=wan.local_mac, type=0x8864)
                    / PPPoE(sessionid=session_id)
                    / PPP(proto=protocol)
                    / Raw(struct.pack("!BBH", code, ident, 4 + len(body)) + body)
                )

            # IPCP and IPv6CP share RUC handling, and each has its own
            # Configure identifier. Subsequent negotiation uses the original ID.
            for proto in (0x8021, 0x8057):
                unknown_ncp = ncp_packet(proto, 99, 97, b"unknown")
                code_reject = self.send_and_expect(wan, [unknown_ncp], wan)[0]
                rejected = bytes(code_reject[PPPoE].payload)
                original = bytes(unknown_ncp[PPPoE].payload)[2:]
                self.assertEqual(rejected[:3], struct.pack("!HB", proto, 7))
                self.assertEqual(struct.unpack("!H", rejected[4:6])[0],
                                 4 + len(original))
                self.assertEqual(rejected[6:6 + len(original)], original)

            ipcp = requests[0x8021]
            self.assertEqual(ipcp[2], 1)
            self.assertEqual(ipcp[6:12], b"\x03\x06\x00\x00\x00\x00")
            self.assertEqual(ipcp[12:24],
                             b"\x81\x06" + b"\0" * 4 + b"\x83\x06" + b"\0" * 4)
            # An unsupported secondary DNS must not fail IPCP.
            retry = self.send_and_expect(
                wan, [ncp_packet(0x8021, 4, ipcp[3], ipcp[18:24])], wan
            )[0]
            ipcp = bytes(retry[PPPoE].payload)
            self.assertEqual(ipcp[4:6], b"\x00\x10")
            ip4_option = b"\x03\x06\xc0\x00\x02\x02"
            dns_option = b"\x81\x06\xc0\x00\x02\x35"
            new_req = self.send_and_expect(
                wan, [ncp_packet(0x8021, 3, ipcp[3],
                                 ip4_option + dns_option + b"\x63\x02")], wan
            )[0]
            new_ipcp = bytes(new_req[PPPoE].payload)
            self.assertEqual(new_ipcp[6:12], ip4_option)
            self.assertNotEqual(new_ipcp[3], ipcp[3])
            peer4 = b"\x03\x06\xc0\x00\x02\x01"
            ip4_ack = self.send_and_expect(
                wan, [ncp_packet(0x8021, 1, 111, peer4)], wan
            )[0]
            self.assertEqual(bytes(ip4_ack[PPPoE].payload)[2:12],
                             b"\x02\x6f\x00\x0a" + peer4)
            self.assertEqual(new_ipcp[12:18], dns_option)
            self.pg_send(wan, [ncp_packet(0x8021, 2, new_ipcp[3],
                                          ip4_option + dns_option)])

            ipv6cp = requests[0x8057]
            self.assertEqual(ipv6cp[2], 1)
            iid = ipv6cp[6:16]
            if iid_collision:
                colliding = ncp_packet(0x8057, 1, 110, iid)
                response = self.send_and_expect(wan, [colliding], wan)[0]
                body = bytes(response[PPPoE].payload)
                self.assertEqual(body[:4], b"\x80\x57\x03\x6e")
                self.assertEqual(body[6:8], b"\x01\x0a")
                self.assertNotIn(body[8:16], (iid[2:], b"\0" * 8))
                self.assertEqual(body[8] & 2, 0)
            peer6 = b"\x01\x0a\x02\x00\x00\x00\x00\x00\x00\x01"
            ip6_ack = self.send_and_expect(
                wan, [ncp_packet(0x8057, 1, 112, peer6)], wan
            )[0]
            self.assertEqual(bytes(ip6_ack[PPPoE].payload)[2:16],
                             b"\x02\x70\x00\x0e" + peer6)
            self.pg_send(wan, [ncp_packet(0x8057, 2, ipv6cp[3], iid)])
            deadline = time.monotonic() + 2
            while time.monotonic() < deadline:
                state = self.vapi.cli("show pppoe client")
                if "ipcp Opened" in state and "ipv6cp Opened" in state:
                    break
                time.sleep(0.05)
            self.assertIn("state PADS", state)
            self.assertIn("session-id 77", state)
            self.assertIn("lcp Opened", state)
            self.assertIn("auth Complete", state)
            self.assertIn("ipcp Opened local 192.0.2.2 peer 192.0.2.1", state)
            self.assertIn("dns1 192.0.2.53", state)
            self.assertNotIn("dns2 ", state)
            self.assertIn("ipv6cp Opened", state)
            self.assertIn("network-interface pppoe_client", state)
            self.assertIn("ip4 up ip6 up default-route no", state)
            row = self.vapi.pppoe_client_dump(sw_if_index=wan.sw_if_index)[0]
            self.assertEqual(row.session_id, 77)
            self.assertTrue(row.lcp_opened and row.auth_complete)
            self.assertTrue(row.ip4_up and row.ip6_up)
            self.assertEqual(str(row.local_ip4), "192.0.2.2")
            self.assertEqual(str(row.primary_dns), "192.0.2.53")
            self.assertEqual(str(row.secondary_dns), "0.0.0.0")
            self.assertEqual(row.local_magic, struct.unpack("!I", local_magic)[0])
            self.assertEqual(row.peer_magic, struct.unpack("!I", peer_magic)[0])
            self.assertEqual(str(row.peer_ip4), "192.0.2.1")
            self.assertNotEqual(row.network_sw_if_index, 0xffffffff)
            self.assertGreaterEqual(row.pads_rx, 1)
            name = state.split("network-interface ", 1)[1].split()[0]
            if jumbo:
                self.assertEqual(row.max_mru, mru)
                self.assertEqual(row.peer_mru, negotiated_mru)
                if peer_default_mru:
                    self.assertEqual(row.local_mru, 1500)
                interfaces = self.vapi.sw_interface_dump(
                    sw_if_index=row.network_sw_if_index
                )
                self.assertEqual(
                    interfaces[0].mtu[0],
                    1492 if jumbo_fallback or jumbo_reject else negotiated_mru,
                )
            addresses = self.vapi.cli("show interface address")
            self.assertIn(name, addresses)
            self.assertIn("192.0.2.2", addresses)
            self.assertIn("client-mode", self.vapi.cli("show pppoe session"))

            # RFC 1661: unsupported CCP is rejected, including its information.
            unsupported = ncp_packet(0x80FD, 1, 114)
            rejected = self.send_and_expect(wan, [unsupported], wan)[0]
            reject_payload = bytes(rejected[PPPoE].payload)
            self.assertEqual(reject_payload[:3], b"\xc0\x21\x08")
            self.assertEqual(reject_payload[4:6], b"\x00\x0a")
            self.assertEqual(reject_payload[6:12], bytes(unsupported[PPPoE].payload))
            rejected2 = self.send_and_expect(wan, [unsupported], wan)[0]
            self.assertNotEqual(bytes(rejected2[PPPoE].payload)[3], reject_payload[3])

            if auth == 0xC223:
                # A new challenge in the network phase must not withdraw
                # either NCP or recreate the managed interface.
                challenge = b"second-challenge"
                ident = 14
                request = auth_packet(
                    1, ident, bytes([len(challenge)]) + challenge + b"ac"
                )
                response = self.send_and_expect(wan, [request], wan)[0]
                digest = hashlib.md5(
                    bytes([ident]) + b"test-secret" + challenge
                ).digest()
                response_payload = bytes(response[PPPoE].payload)
                self.assertEqual(response_payload[:4], b"\xc2\x23\x02\x0e")
                self.assertEqual(response_payload[6:23], b"\x10" + digest)
                pending = self.vapi.pppoe_client_dump(sw_if_index=wan.sw_if_index)[0]
                self.assertTrue(pending.ip4_up and pending.ip6_up)
                self.assertEqual(pending.network_sw_if_index, row.network_sw_if_index)
                self.pg_send(wan, [auth_packet(3, ident, b"OK")])
                after = self.vapi.pppoe_client_dump(sw_if_index=wan.sw_if_index)[0]
                self.assertTrue(after.auth_complete and after.ip4_up and after.ip6_up)
                self.assertEqual(after.session_id, 77)
                self.assertEqual(after.network_sw_if_index, row.network_sw_if_index)

            if control_mru:
                unknown = control(99, 116, b"x" * 1300)
                response = self.send_and_expect(wan, [unknown], wan)[0]
                payload = bytes(response[PPPoE].payload)
                self.assertEqual(payload[:3], b"\xc0\x21\x07")
                self.assertEqual(payload[6:], bytes(unknown[PPPoE].payload)[2:])

            # Passive LCP Echo must work after the network phase opens.
            echo = self.send_and_expect(wan, [control(9, 117, peer_magic)], wan)[0]
            self.assertEqual(bytes(echo[PPPoE].payload)[:10],
                             b"\xc0\x21\x0a\x75\x00\x08" + local_magic)

            # The negotiated peer host route and shared data plane must
            # support traffic in both directions without a default route.
            inbound = (
                Ether(src=wan.remote_mac, dst=wan.local_mac, type=0x8864)
                / PPPoE(sessionid=77)
                / PPP(proto=0x21)
                / IP(src="192.0.2.1", dst=lan.remote_ip4)
                / UDP(sport=1234, dport=5678)
            )
            self.send_and_expect(wan, [inbound] * 5, lan)
            if chain_padding:
                # Force 128-byte PG buffers; the declared payload terminates
                # either in the first or second buffer, followed by padding.
                packets = []
                for size in (64, 180):
                    original = inbound / Raw(b"x" * size)
                    packets.append(Ether(bytes(original) + b"\0" * 300))
                get_input_cli = wan.get_input_cli
                with mock.patch.object(
                    wan, "get_input_cli",
                    side_effect=lambda *args, **kwargs:
                        get_input_cli(*args, **kwargs) + " buffer-size 128",
                ):
                    received = self.send_and_expect(wan, packets * 3, lan)
                self.assertEqual(len(received), 6)
                for packet in received:
                    self.assertEqual(len(bytes(packet[IP])), packet[IP].len)
                    self.assertIn(len(bytes(packet[UDP].payload)), (64, 180))
            outbound = (
                Ether(src=lan.remote_mac, dst=lan.local_mac)
                / IP(src=lan.remote_ip4, dst="192.0.2.1")
                / UDP(sport=5678, dport=1234)
            )
            encap = self.send_and_expect(lan, [outbound], wan)[0]
            self.assertEqual(encap[PPPoE].sessionid, 77)
            self.assertEqual(encap[IP].dst, "192.0.2.1")
            if rejected_protocol:
                packet = control(8, 118, struct.pack("!H", rejected_protocol))
                if rejected_protocol == 0xC021:
                    end = self.send_and_expect(wan, [packet], wan, n_rx=1)[0]
                    self.assertTrue(end.haslayer(PPPoED))
                    self.assertEqual(end[PPPoED].code, 0xA7)
                    self.assertEqual(end[PPPoED].sessionid, 77)
                    return
                self.send_and_assert_no_replies(wan, [packet], timeout=0.2)
                after = self.vapi.pppoe_client_dump(
                    sw_if_index=wan.sw_if_index)[0]
                self.assertEqual(bool(after.ip4_up), rejected_protocol != 0x0021)
                self.assertEqual(bool(after.ip6_up), rejected_protocol != 0x0057)
                self.assertEqual(after.session_id, 77)
                self.assertEqual(after.network_sw_if_index, row.network_sw_if_index)
                if rejected_protocol == 0x0021:
                    self.send_and_assert_no_replies(wan, [inbound], timeout=0.2)
                else:
                    self.send_and_expect(wan, [inbound], lan)

            if ncp_term_ack:
                req = self.send_and_expect(
                    wan, [ncp_packet(0x8021, 6, 118)], wan, n_rx=1
                )[0]
                payload = bytes(req[PPPoE].payload)
                self.assertEqual(payload[:3], b"\x80\x21\x01")
                after = self.vapi.pppoe_client_dump(
                    sw_if_index=wan.sw_if_index)[0]
                self.assertFalse(after.ip4_up)
                self.assertTrue(after.ip6_up)
                self.assertEqual(after.session_id, 77)
                self.send_and_expect(wan, [ncp_packet(0x8021, 1, 119, peer4)], wan)
                self.pg_send(wan, [ncp_packet(0x8021, 2, payload[3], payload[6:])])
                deadline = time.monotonic() + 2
                while time.monotonic() < deadline:
                    after = self.vapi.pppoe_client_dump(
                        sw_if_index=wan.sw_if_index)[0]
                    if after.ip4_up:
                        break
                    time.sleep(0.05)
                self.assertTrue(after.ip4_up and after.ip6_up)

            if iid_recovery:
                replies = self.send_and_expect(
                    wan, [ncp_packet(0x8057, 1, 120)], wan, n_rx=2
                )
                conf = {bytes(p[PPPoE].payload)[2]: bytes(p[PPPoE].payload)
                        for p in replies}
                self.assertEqual(set(conf), {1, 3})
                self.assertEqual(conf[3][6:8], b"\x01\x0a")
                self.send_and_assert_no_replies(
                    wan, [ncp_packet(0x8057, 1, 121)], timeout=0.2
                )
                self.assertIn("ipv6cp Stopped", self.vapi.cli("show pppoe client"))
                self.send_and_assert_no_replies(
                    wan, [ncp_packet(0x8057, 1, 122)], timeout=0.2
                )
                stale = self.send_and_expect(
                    wan, [ncp_packet(0x8057, 2, conf[1][3], conf[1][6:])], wan
                )[0]
                self.assertEqual(bytes(stale[PPPoE].payload)[:3], b"\x80\x57\x06")
                down = self.vapi.pppoe_client_dump(sw_if_index=wan.sw_if_index)[0]
                self.assertTrue(down.ip4_up)
                self.assertFalse(down.ip6_up)
                replies = self.send_and_expect(
                    wan, [ncp_packet(0x8057, 1, 123, peer6)], wan, n_rx=2
                )
                conf = {bytes(p[PPPoE].payload)[2]: bytes(p[PPPoE].payload)
                        for p in replies}
                self.assertEqual(set(conf), {1, 2})
                self.pg_send(wan, [ncp_packet(0x8057, 2, conf[1][3], conf[1][6:])])
                deadline = time.monotonic() + 2
                while time.monotonic() < deadline:
                    restored = self.vapi.pppoe_client_dump(
                        sw_if_index=wan.sw_if_index)[0]
                    if restored.ip6_up:
                        break
                    time.sleep(0.05)
                self.assertTrue(restored.ip4_up and restored.ip6_up)
                self.assertEqual(restored.session_id, row.session_id)
                self.assertEqual(restored.network_sw_if_index, row.network_sw_if_index)

            if ncp_lifecycle:
                # Renegotiate IPv4 while IPv6 remains published.
                replies = self.send_and_expect(
                    wan, [ncp_packet(0x8021, 1, 121, peer4)], wan, n_rx=2
                )
                conf = {bytes(p[PPPoE].payload)[2]: bytes(p[PPPoE].payload)
                        for p in replies}
                self.assertEqual(set(conf), {1, 2})
                down = self.vapi.pppoe_client_dump(sw_if_index=wan.sw_if_index)[0]
                self.assertFalse(down.ip4_up)
                self.assertTrue(down.ip6_up)
                self.assertEqual(down.network_sw_if_index, row.network_sw_if_index)
                self.assertEqual(down.session_id, 77)
                self.pg_send(wan, [ncp_packet(0x8021, 2, conf[1][3], conf[1][6:])])
                deadline = time.monotonic() + 2
                while time.monotonic() < deadline:
                    restored = self.vapi.pppoe_client_dump(
                        sw_if_index=wan.sw_if_index)[0]
                    if restored.ip4_up:
                        break
                    time.sleep(0.05)
                self.assertTrue(restored.ip4_up and restored.ip6_up)
                self.assertEqual(restored.network_sw_if_index, row.network_sw_if_index)
                # Termination and retransmission must not disturb IPv4.
                for ident in (122, 123):
                    ack = self.send_and_expect(
                        wan, [ncp_packet(0x8057, 5, ident)], wan
                    )[0]
                    self.assertEqual(bytes(ack[PPPoE].payload)[:6],
                                     struct.pack("!HBBH", 0x8057, 6, ident, 4))
                remaining = self.vapi.pppoe_client_dump(
                    sw_if_index=wan.sw_if_index)[0]
                self.assertTrue(remaining.ip4_up)
                self.assertFalse(remaining.ip6_up)
                self.assertEqual(remaining.network_sw_if_index, row.network_sw_if_index)
                self.send_and_expect(wan, [inbound] * 5, lan)
                self.send_and_expect(lan, [outbound], wan)
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    state = self.vapi.cli("show pppoe client")
                    if "ipv6cp Stopped" in state:
                        break
                    time.sleep(0.05)
                self.assertIn("ipv6cp Stopped", state)
                # A fresh Configure-Request reopens only the stopped family.
                replies = self.send_and_expect(
                    wan, [ncp_packet(0x8057, 1, 124, peer6)], wan, n_rx=2
                )
                conf = {bytes(p[PPPoE].payload)[2]: bytes(p[PPPoE].payload)
                        for p in replies}
                self.assertEqual(set(conf), {1, 2})
                self.pg_send(wan, [ncp_packet(0x8057, 2, conf[1][3], conf[1][6:])])
                deadline = time.monotonic() + 2
                while time.monotonic() < deadline:
                    restored = self.vapi.pppoe_client_dump(
                        sw_if_index=wan.sw_if_index)[0]
                    if restored.ip6_up:
                        break
                    time.sleep(0.05)
                self.assertTrue(restored.ip4_up and restored.ip6_up)
                self.assertEqual(restored.network_sw_if_index, row.network_sw_if_index)
                self.assertEqual(restored.session_id, row.session_id)

            padt = (
                Ether(src=wan.remote_mac, dst=wan.local_mac, type=0x8863)
                / PPPoED(code=0xA7, sessionid=77)
            )
            if redial:
                original_sw = row.network_sw_if_index
                static_dest = "198.51.100.7"
                self.vapi.cli(f"ip route add {static_dest}/32 via {name}")
                persistent = outbound.copy()
                persistent[IP].dst = static_dest
                first = self.send_and_expect(lan, [persistent], wan)[0]
                self.assertEqual(first[PPPoE].sessionid, 77)
                padi2 = self.send_and_expect(wan, [padt], wan)[0]
                self.assertEqual(padi2[PPPoED].code, 0x09)
                detached = self.vapi.pppoe_client_dump(
                    sw_if_index=wan.sw_if_index)[0]
                self.assertEqual(detached.network_sw_if_index, original_sw)
                self.assertEqual(detached.session_id, 0)
                self.assertFalse(detached.ip4_up or detached.ip6_up)
                self.assertNotIn("192.0.2.2",
                                 self.vapi.cli("show interface address"))
                self.send_and_assert_no_replies(wan, [inbound], timeout=0.2)
                self.send_and_assert_no_replies(lan, [persistent], timeout=0.2)
                token2 = self.find_tag(padi2, 0x0103)
                self.assertNotEqual(token2, token)
                host2 = self.tag(0x0103, token2)
                pado2 = (Ether(src=wan.remote_mac, dst=wan.local_mac, type=0x8863)
                         / PPPoED(code=0x07, sessionid=0)
                         / Raw(service + host2 + self.tag(0x0102, b"test-ac")))
                padr2 = self.send_and_expect(wan, [pado2], wan)[0]
                self.assertEqual(padr2[PPPoED].code, 0x19)
                session_id = 88
                pads2 = (Ether(src=wan.remote_mac, dst=wan.local_mac, type=0x8863)
                         / PPPoED(code=0x65, sessionid=session_id)
                         / Raw(service + host2))
                req2 = self.send_and_expect(wan, [pads2], wan)[0]
                lc = bytes(req2[PPPoE].payload)
                self.assertEqual(lc[:3], b"\xc0\x21\x01")
                new_magic = struct.pack("!I",
                    (struct.unpack("!I", lc[12:16])[0] % 0xffffffff) + 1)
                peer_opt = b"\x01\x04\x05\xd4\x05\x06" + new_magic
                self.send_and_expect(wan, [control(1, 123, peer_opt)], wan)
                ncps = self.send_and_expect(
                    wan, [control(2, lc[3], lc[6:2 + struct.unpack("!H", lc[4:6])[0]])],
                    wan, n_rx=2
                )
                ncps = {struct.unpack("!H", bytes(p[PPPoE].payload)[:2])[0]:
                        bytes(p[PPPoE].payload) for p in ncps}
                ip4_new = b"\x03\x06\xc0\x00\x02\x03"
                dns_new = b"\x81\x06\xc0\x00\x02\x35\x83\x06\xc0\x00\x02\x36"
                rq = self.send_and_expect(
                    wan, [ncp_packet(0x8021, 3, ncps[0x8021][3],
                                     ip4_new + dns_new)], wan
                )[0]
                rq = bytes(rq[PPPoE].payload)
                self.send_and_expect(wan, [ncp_packet(0x8021, 1, 124, peer4)], wan)
                self.pg_send(wan, [ncp_packet(0x8021, 2, rq[3], ip4_new + dns_new)])
                self.send_and_expect(wan, [ncp_packet(0x8057, 1, 125, peer6)], wan)
                self.pg_send(wan, [ncp_packet(0x8057, 2, ncps[0x8057][3],
                                               ncps[0x8057][6:16])])
                deadline = time.monotonic() + 2
                while time.monotonic() < deadline:
                    restored = self.vapi.pppoe_client_dump(
                        sw_if_index=wan.sw_if_index)[0]
                    if restored.ip4_up and restored.ip6_up:
                        break
                    time.sleep(0.05)
                self.assertTrue(restored.ip4_up and restored.ip6_up)
                self.assertEqual(restored.network_sw_if_index, original_sw)
                self.assertEqual(restored.session_id, 88)
                self.assertEqual(str(restored.local_ip4), "192.0.2.3")
                after = self.send_and_expect(lan, [persistent], wan)[0]
                self.assertEqual(after[PPPoE].sessionid, 88)
                self.send_and_assert_no_replies(wan, [inbound], timeout=0.2)
                current = inbound.copy()
                current[PPPoE].sessionid = 88
                self.send_and_expect(wan, [current], lan)
                self.vapi.cli(f"ip route del {static_dest}/32 via {name}")
                padt[PPPoED].sessionid = 88

            if termination in ("local", "timeout"):
                self.pg_enable_capture(self.pg_interfaces)
                self.vapi.pppoe_client_disconnect(sw_if_index=wan.sw_if_index)
                request = wan.get_capture(1, timeout=2)[0]
                term = bytes(request[PPPoE].payload)
                self.assertEqual(term[:3], b"\xc0\x21\x05")
                self.assertEqual(term[4:6], b"\x00\x04")
                closing = self.vapi.pppoe_client_dump(sw_if_index=wan.sw_if_index)[0]
                self.assertTrue(closing.runtime)
                self.assertFalse(closing.ip4_up or closing.ip6_up)
                if termination == "local":
                    self.send_and_assert_no_replies(
                        wan, [control(6, (term[3] + 1) & 0xff)], timeout=0.2
                    )
                    self.assertTrue(self.vapi.pppoe_client_dump(
                        sw_if_index=wan.sw_if_index)[0].runtime)
                    end = self.send_and_expect(wan, [control(6, term[3])], wan)[0]
                else:
                    self.pg_enable_capture(self.pg_interfaces)
                    retry = wan.get_capture(1, timeout=5)[0]
                    self.assertEqual(bytes(retry[PPPoE].payload), term)
                    self.pg_enable_capture(self.pg_interfaces)
                    end = wan.get_capture(1, timeout=5)[0]
                self.assertEqual(end[PPPoED].code, 0xA7)
                self.assertEqual(end[PPPoED].sessionid, 77)
                deadline = time.monotonic() + 2
                while time.monotonic() < deadline:
                    if not self.vapi.pppoe_client_dump(
                        sw_if_index=wan.sw_if_index)[0].runtime:
                        break
                    time.sleep(0.05)
                self.assertFalse(self.vapi.pppoe_client_dump(
                    sw_if_index=wan.sw_if_index)[0].runtime)
            elif termination == "peer":
                for ident in (119, 120):
                    reply = self.send_and_expect(wan, [control(5, ident)], wan)[0]
                    self.assertEqual(bytes(reply[PPPoE].payload)[:6],
                                     struct.pack("!HBBH", 0xC021, 6, ident, 4))
                    row = self.vapi.pppoe_client_dump(sw_if_index=wan.sw_if_index)[0]
                    self.assertFalse(row.ip4_up or row.ip6_up)
                self.pg_enable_capture(self.pg_interfaces)
                end = wan.get_capture(1, timeout=5)[0]
                self.assertEqual(end[PPPoED].code, 0xA7)
            else:
                self.pg_send(wan, [padt])
            deadline = time.monotonic() + 2
            while time.monotonic() < deadline:
                closed = self.vapi.pppoe_client_dump(
                    sw_if_index=wan.sw_if_index)[0]
                if not closed.runtime or (not closed.session_id and
                        not closed.ip4_up and not closed.ip6_up):
                    break
                time.sleep(0.05)
            self.assertFalse(closed.ip4_up or closed.ip6_up)
            if termination in ("local", "timeout"):
                self.assertFalse(closed.runtime)
                self.assertNotIn(name, self.vapi.cli("show interface address"))
            else:
                self.assertTrue(closed.runtime)
                self.assertEqual(closed.network_sw_if_index,
                                 row.network_sw_if_index)
                self.assertEqual(closed.session_id, 0)
                self.assertEqual((closed.local_mru, closed.peer_mru), (0, 0))
            self.assertNotIn("client-mode", self.vapi.cli("show pppoe session"))
            self.assertNotIn("192.0.2.2", self.vapi.cli("show interface address"))
            if redial:
                self.assertNotIn("192.0.2.3", self.vapi.cli("show interface address"))
        finally:
            state = self.vapi.cli("show pppoe client")
            if wan.name in state and "state Configured" not in state:
                wan.admin_down()
                rows = self.vapi.pppoe_client_dump(sw_if_index=wan.sw_if_index)
                if rows and rows[0].runtime:
                    self.vapi.cli(f"pppoe client disconnect interface {wan.name}")
            if wan.name in self.vapi.cli("show pppoe client discovery"):
                self.vapi.cli(f"pppoe client discover interface {wan.name} stop")
            if "state Configured" in self.vapi.cli("show pppoe client"):
                self.vapi.cli(f"set pppoe client interface {wan.name} del")


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
