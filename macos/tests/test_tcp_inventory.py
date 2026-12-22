"""Synthetic Darwin TCP inventories. No networking or live socket enumeration."""
import subprocess
import unittest
from unittest.mock import Mock, patch

from netguard import strict_probe, tcp_inventory, tunnel
from netguard.launch_gate import Refused

HEADER = ("Proto Recv-Q Send-Q Local Address Foreign Address (state) rxbytes txbytes "
          "rhiwat shiwat process:pid state options gencnt flags flags1 usecnt rtncnt fltrs\n")
ROW = ("tcp4 0 0 127.0.0.1.3128 127.0.0.1.48031 ESTABLISHED 30 50 1024 1024 "
       "Test Core:345 00002 00000000 0000000000001aaa 00000000 00000000 1 1 000000\n")
PAIR = ("127.0.0.1.3128", "127.0.0.1.48031")
FILES = "p345\nf7\nn127.0.0.1:3128->127.0.0.1:48031\n"
REVERSE = "f8\nn127.0.0.1:48031->127.0.0.1:3128\n"


class TCPInventory(unittest.TestCase):
    def test_exact_process_one_descriptor_and_one_direction(self):
        match = tcp_inventory.descriptor_match
        self.assertTrue(match(FILES + REVERSE, 345, 3128, 48031))
        self.assertTrue(match(FILES + REVERSE, 345, 48031, 3128))
        self.assertFalse(match(FILES, 345, 48031, 3128))
        self.assertFalse(match(FILES, 346, 3128, 48031))
        for data in (None, "", FILES[:-1], FILES.replace("f7\n", ""), FILES.replace("p345", "p0345"),
                     FILES + REVERSE.replace("f8", "f7"), FILES + "p123\n" + REVERSE,
                     FILES.replace("48031", "48031 (ESTABLISHED)"), FILES + "f4\n",
                     FILES + FILES[5:].replace("f7", "f3"), FILES.replace("f7", "f-1"),
                     FILES.replace("127.0.0.1:", "127.0.0.2:"), FILES + "\n"):
            self.assertFalse(match(data, 345, 3128, 48031))

    def test_empty_table_on_27_requires_exact_established_fd(self):
        sock = Mock()
        sock.getpeername.return_value = (tunnel.LOCAL, 3128)
        sock.getsockname.return_value = (tunnel.LOCAL, 48031)
        empty = subprocess.CompletedProcess([], 0, "", "")
        proof = subprocess.CompletedProcess([], 0, FILES, "")
        with patch.object(tunnel.platform, "mac_ver", return_value=("27.0.1", (), "")), \
                patch.object(tunnel.util, "run", side_effect=[empty, proof]) as run:
            tunnel.confirm_peer(sock, 345)
            run.assert_called_with(["/usr/sbin/lsof", "-nP", "-a", "-p", "345", "-iTCP",
                                    "-sTCP:ESTABLISHED", "-Fpfn"], timeout=2)
        for status, fields, err in ((0, "", ""), (0, FILES, "partial"), (1, FILES, ""),
                                    (0, FILES.replace("p345", "p987"), "")):
            with patch.object(tunnel.platform, "mac_ver", return_value=("27.0", (), "")), \
                    patch.object(tunnel.util, "run", side_effect=[empty, subprocess.CompletedProcess(
                        [], status, fields, err)]), self.assertRaises(Refused):
                tunnel.confirm_peer(sock, 345)
        sock.getpeername.side_effect = [(tunnel.LOCAL, 3128), (tunnel.LOCAL, 3129)]
        with patch.object(tunnel.platform, "mac_ver", return_value=("27.0", (), "")), \
                patch.object(tunnel.util, "run", side_effect=[empty, proof]), self.assertRaises(Refused):
            tunnel.confirm_peer(sock, 345)

    def test_no_alternative_after_an_error_or_disagreement(self):
        sock = Mock()
        sock.getpeername.return_value = (tunnel.LOCAL, 3128)
        sock.getsockname.return_value = (tunnel.LOCAL, 48031)
        for version, status, data, err in (
                ("26", 0, "", ""), ("", 0, "", ""), ("27", 1, "", ""), ("27", 0, "", "warning"),
                ("27", 0, HEADER, ""), ("27", 0, " ", ""), ("27", 0, "unsupported\n", ""),
                ("27", 0, HEADER + ROW + ROW, ""), ("27", 0, HEADER + ROW.replace("345 ", "987 "), "")):
            with patch.object(tunnel.platform, "mac_ver", return_value=(version, (), "")), \
                    patch.object(tunnel.util, "run", return_value=subprocess.CompletedProcess(
                        [], status, data, err)) as run, self.assertRaises(Refused):
                try:
                    tunnel.confirm_peer(sock, 345)
                finally:
                    run.assert_called_once()

    def test_exact_owner_with_spaces_or_hidden_name(self):
        for label in ("Test Core:345", "Test 12 Core:345", "Test  345:345", ":345"):
            table = HEADER + ROW.replace("Test Core:345", label)
            self.assertEqual(tunnel.owner(table, 3128, 48031), 345)
            record, = tcp_inventory.established(table, PAIR)
            self.assertEqual((record.rx, record.tx), (30, 50))
            self.assertEqual((record.local, record.remote), PAIR)
            self.assertIsNone(tunnel.owner(table, 48031, 3128))

    def test_either_numeric_or_named_pid_but_never_effective_owner(self):
        head = HEADER.replace("process:pid", "pid epid")
        table = head + ROW.replace("Test Core:345", "123 345")
        self.assertEqual(tunnel.owner(table, 3128, 48031), 123)
        for bad in ("123:345 345", "123", "123 345 345", "123 345:345"):
            self.assertIsNone(tunnel.owner(head + ROW.replace("Test Core:345", bad), 3128, 48031))

    def test_decoy_word_or_incomplete_inventory_never_authorizes(self):
        for name in ("fixture:345 helper:987", "345", "name:345 unrelated", "name:0",
                     "core:0345", "core:345:987", "name:-1", "name:３４５"):
            self.assertIsNone(tunnel.owner(HEADER + ROW.replace("Test Core:345", name), 3128, 48031))
        for table in (HEADER + ROW + ROW[:59], HEADER + ROW + ROW.replace("345 ", "987 "),
                      HEADER + ROW + HEADER, HEADER + ROW + ROW.replace("ESTABLISHED", "CLOSED"),
                      HEADER.replace("rxbytes", "pid") + ROW, HEADER.replace("state options", "state pid") + ROW,
                      HEADER + ROW.replace("00002", "bad-value"), HEADER + ROW.rsplit(" ", 1)[0],
                      HEADER + ROW.replace("tcp4", "tcp46"), HEADER + ROW.replace("30 50", "30")):
            self.assertIsNone(tunnel.owner(table, 3128, 48031))

    def test_ambiguous_or_failed_lookup_sends_no_connect(self):
        for status, data, err in [(0, HEADER + ROW.replace("Test Core:345", "fixture:345 other:999"), ""),
                                  (0, HEADER + ROW, "incomplete"), (1, HEADER + ROW, ""),
                                  (0, HEADER + ROW + ROW[:59], ""), (0, HEADER + ROW.replace("345 ", "987 "), "")]:
            with patch.object(tunnel.socket, "socket") as factory, patch.object(tunnel.util, "run") as run:
                sock = factory.return_value
                sock.getsockname.return_value = (tunnel.LOCAL, 48031)
                sock.getpeername.return_value = (tunnel.LOCAL, 3128)
                run.return_value = subprocess.CompletedProcess([], status, data, err)
                with self.assertRaises(Refused):
                    tunnel.connect(Mock(port=3128, pid=345), "api.anthropic.com")
                run.assert_called_once()
                sock.sendall.assert_not_called()
                sock.close.assert_called_once()

    def test_legacy_peer_discovery_uses_same_owner_rules(self):
        def peers(rows):
            with patch.object(strict_probe, "_public", side_effect=lambda s: s == "198.51.100.22"):
                return strict_probe._peers(HEADER + rows, 345, {"192.0.2.10": "en0"}, {4343})

        row = ROW.replace(PAIR[0], "192.0.2.10.4177").replace(PAIR[1], "198.51.100.22.4343")
        self.assertEqual(peers(row), (["198.51.100.22"], 4343, ("en0", "192.0.2.10")))
        for invalid in (row + row, row + row.replace("345 ", "987 "), row.replace("30 50", "0 50"),
                        row.replace("Test Core:345", "fixture:345 helper:987"), row.rsplit(" ", 2)[0]):
            with self.assertRaises(ValueError):
                peers(invalid)
