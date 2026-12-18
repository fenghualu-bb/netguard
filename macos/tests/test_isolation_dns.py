"""No real resolver or firewall. All dig responses, clocks and tables are fixtures."""
import subprocess
import unittest
from unittest import mock

from fakes import make_service
from netguard import claude, config, isolation_dns, paths, probes
from netguard.service import UserError


def reply(name, family, addresses=(), status="NOERROR"):
    body = (";; Got answer:\n;; ->>HEADER<<- opcode: QUERY, status: %s, id: 124\n"
            ";; flags: qr rd ra; QUERY: 1, ANSWER: %d, AUTHORITY: 0, ADDITIONAL: 0\n"
            "\n;; QUESTION SECTION:\n;%s.\t\tIN\t%s\n\n" % (status, len(addresses), name, family))
    if addresses:
        body += ";; ANSWER SECTION:\n"
    for ip in addresses:
        body += "%s.\t1\tIN\t%s\t%s\n" % (name, family, ip)
    return subprocess.CompletedProcess([], 0, body, "")


class BoundAnswers(unittest.TestCase):
    def setUp(self):
        self.probe = probes.Probes(config.validate({}), runner=self.fake_dig)
        self.probe.route_interface = lambda resolver: "utun8"
        self.probe.interfaces = lambda: {"utun8": {"inet": ["198.18.0.1"]}}
        self.answer = reply("claude.ai", "AAAA")

    def fake_dig(self, argv, **kwargs):
        self.assertEqual(argv[:4], [paths.DIG, "@1.1.1.1", "-b", "198.18.0.1"])
        self.assertIn("+comments", argv)
        self.assertIn("+question", argv)
        self.assertIn("+answer", argv)
        self.assertNotIn("+short", argv)
        family, name = argv[-2:]
        if family == "AAAA":
            return self.answer
        return reply(name, family, ("198.18.0.4",))

    def read(self):
        records = self.probe.isolation_records(["claude.ai"], "utun8")
        return isolation_dns.inventory(["claude.ai"], records)

    def test_answered_empty_aaaa_and_dual_stack(self):
        self.assertEqual(self.read(), ({"198.18.0.4"}, []))
        self.answer = reply("claude.ai", "AAAA", ["fdfe:dcba:9876:0:0:0:0:2"])
        self.answer.stdout = "; <<>> DiG <<>>\n; (1 server found)\n" + self.answer.stdout
        self.assertEqual(self.read(), ({"198.18.0.4", "fdfe:dcba:9876::2"}, []))

    def test_ambiguous_or_error_result_is_not_an_empty_aaaa(self):
        good = self.answer.stdout
        for result in (reply("claude.ai", "AAAA", status="SERVFAIL"),
                       reply("claude.ai", "AAAA", status="NXDOMAIN"),
                       reply("www.claude.ai", "AAAA"), reply("claude.ai", "A"),
                       reply("claude.ai", "AAAA", ["2001:db8::1"]),
                       reply("claude.ai", "AAAA", ["fdfe:dcba:9876::2/64"]),
                       reply("claude.ai", "AAAA", ["fdfe:dcba:9876::2%en0"]),
                       subprocess.CompletedProcess([], 124, good, ""),
                       subprocess.CompletedProcess([], 0, good.replace("qr rd", "qr tc rd"), ""),
                       subprocess.CompletedProcess([], 0, good.replace("ANSWER: 0", "ANSWER: 1"), ""),
                       subprocess.CompletedProcess([], 0, "", "")):
            with self.subTest(result=result):
                self.answer = result
                self.assertEqual(self.read(), ({"198.18.0.4"}, [("claude.ai", "AAAA")]))

    def test_realistic_partial_refresh_does_not_shrink_flat_previous_snapshot(self):
        names = ("claude.ai", "api.claude.ai")
        old = {"198.18.0.3", "198.18.0.4"}

        def partial(argv, **kwargs):
            family, name = argv[-2:]
            if family == "AAAA":
                return reply(name, family)
            if name == "api.claude.ai":
                return subprocess.CompletedProcess([], 9, "", "timed out")
            return reply(name, family, ["198.18.0.3"])

        self.probe.runner = partial
        s, pf, pr, *_ = make_service(self)
        pr.tun = "utun8"
        pr.fake_ips = sorted(old)
        with mock.patch.object(claude, "DOMAINS", names):
            s.enable(out=lambda *_: None)
            s.isolate(out=lambda *_: None)
            state = s.read_state()
            state.pop("iso_identity")
            state.pop("iso_binding")
            pr.isolation_records = self.probe.isolation_records
            integrity = s.ensure_rules(state)
        self.assertEqual(set(pf.table), old)
        self.assertTrue(state["iso_unverified"])
        self.assertFalse(integrity["complete"])
        self.assertTrue(integrity["resolution_failed"])

    def test_source_move_or_route_loss_invalidates_all_answers(self):
        self.probe.route_interface = mock.Mock(side_effect=["utun8", "en0"])
        self.assertEqual(self.read()[0], set())
        self.probe.route_interface = lambda resolver: "utun8"
        self.probe.interfaces = mock.Mock(side_effect=[
            {"utun8": {"inet": ["198.18.0.1"]}}, {"utun8": {"inet": ["198.18.0.2"]}}])
        self.assertEqual(self.read()[0], set())

    def test_missing_route_never_queries(self):
        self.probe.route_interface = lambda resolver: "en0"
        self.probe.runner = mock.Mock(side_effect=AssertionError("unbound lookup"))
        self.assertEqual(self.read()[0], set())
        self.probe.runner.assert_not_called()


class IsolatedRefresh(unittest.TestCase):
    def setUp(self):
        self.s, self.pf, self.p, self.clock, *_ = make_service(self)
        self.s.enable(out=lambda *_: None)
        self.s.isolate(out=lambda *_: None)
        self.old = set(self.pf.table)
        self.fresh = "198.18.0.91"
        self.p.fake_ips = [self.fresh]
        self.records = self.p.isolation_records(claude.DOMAINS, self.p.tun)
        self.p.isolation_records = lambda *_: self.records

    def refresh(self):
        self.clock.advance(65)
        self.s.tick()
        return self.s.write_status()

    def test_partial_refresh_extends_without_shrinking_or_allowing_release(self):
        key = ("claude.ai", "A")
        self.records[key] = None
        status = self.refresh()
        self.assertEqual(set(self.pf.table), self.old | {self.fresh})
        self.assertEqual(self.s._claude_table["missing"], [key])
        self.assertTrue(status["integrity"]["resolution_failed"])
        self.assertFalse(status["killswitch_complete"])
        self.assertEqual(status["phase"], "degraded")
        with self.assertRaises(UserError):
            self.s.unisolate(out=lambda *_: None)
        self.assertTrue(self.s.read_state()["claude_block"])
        self.records[key] = (self.fresh,)
        self.s.tick()
        self.assertTrue(self.s.write_status()["killswitch_complete"])
        self.assertEqual(self.pf.table, [self.fresh])
        self.s.unisolate(out=lambda *_: None)
        self.assertFalse(self.s.read_state()["claude_block"])

    def test_empty_a_or_missing_aaaa_cannot_retire_old_denies(self):
        self.records["api.anthropic.com", "A"] = ()
        self.records.pop(("claude.ai", "AAAA"))
        self.assertFalse(self.refresh()["killswitch_complete"])
        self.assertEqual(set(self.pf.table), self.old | {self.fresh})
        self.assertEqual(len(self.s._claude_table["missing"]), 2)

    def test_reload_restores_existing_deny_set_even_when_resolver_raises(self):
        def fail(*_):
            self.assertEqual(set(self.pf.table), self.old)
            raise OSError("resolver unavailable")
        self.p.isolation_records = fail
        self.pf.reboot()
        self.assertFalse(self.refresh()["killswitch_complete"])
        self.assertEqual(set(self.pf.table), self.old)
        self.assertTrue(self.s.read_state()["iso_unverified"])

    def test_tun_core_or_route_change_discards_response(self):
        for attr, change in (("tun", "utun9"), ("route", "en0"), ("tun_id", "replaced"),
                             ("cores", [dict(self.p.cores[0], pid=1234)])):
            with self.subTest(attr=attr), mock.patch.object(self.p, attr, getattr(self.p, attr)):
                def moved(*_):
                    setattr(self.p, attr, change)
                    return self.records
                self.p.isolation_records = moved
                state = self.s.read_state()
                self.s.fill_claude_table(state)
                self.assertEqual(set(self.pf.table), self.old)
                self.assertTrue(state["iso_unverified"])
                self.assertFalse(self.s.integrity(state)["complete"])

    def test_unavailable_tun_binding_refuses_lookup(self):
        self.p.tun_id = None
        self.p.isolation_records = mock.Mock()
        self.s.fill_claude_table(self.s.read_state())
        self.p.isolation_records.assert_not_called()
        self.assertEqual(set(self.pf.table), self.old)

    def test_same_interface_name_different_instance_forces_immediate_refresh(self):
        state = self.s.read_state()
        self.p.tun_id = "new instance"
        self.assertTrue(self.s.ensure_rules(state)["complete"])
        self.assertEqual(state["iso_binding"], self.p.tun_id)
        self.assertEqual(self.pf.table, [self.fresh])
        self.p.cores[0]["pid"] += 1
        self.records.pop(("claude.ai", "A"))
        self.assertFalse(self.s.ensure_rules(state)["complete"])
        self.assertFalse(self.s.integrity(state)["complete"])
        with self.assertRaises(UserError):
            self.s.unisolate(out=lambda *_: None)
        self.assertTrue(self.s.read_state()["claude_block"])

    def test_reuse_of_same_utun_during_readback_restores_all_denies(self):
        state = self.s.read_state()
        identity = self.s.inspector().identity()
        self.assertEqual(state["iso_identity"], identity)
        self.assertEqual(state["iso_binding"], self.p.tun_id)
        read = self.s.pf.table_addresses

        def change():
            self.p.tun_id = "new-binding"
            self.p.cores[0]["pid"] += 1
            return read()

        with mock.patch.object(self.s.pf, "table_addresses", side_effect=change):
            self.s.fill_claude_table(state)
        self.assertEqual(set(self.pf.table), self.old | {self.fresh})
        self.assertTrue(state["iso_unverified"])
        self.assertNotEqual(state["iso_binding"], self.p.tun_id)
        self.assertEqual(state["iso_identity"], identity)
        self.s.fill_claude_table(state)
        self.assertFalse(state["iso_unverified"])
        self.assertEqual(state["iso_binding"], self.p.tun_id)
        self.assertEqual(state["iso_identity"], self.s.inspector().identity())
        self.assertNotEqual(state["iso_identity"], identity)
        self.assertEqual(self.pf.table, [self.fresh])

    def test_pf_readback_mismatch_cannot_verify(self):
        with mock.patch.object(self.s.pf, "set_claude_table"):
            self.assertFalse(self.refresh()["killswitch_complete"])
        self.assertTrue(self.s.read_state()["iso_unverified"])
        self.assertTrue(self.refresh()["killswitch_complete"])
        self.assertEqual(self.pf.table, [self.fresh])


if __name__ == "__main__":
    unittest.main()
