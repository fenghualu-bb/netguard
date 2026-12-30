"""The same synthetic kernel, PF, clock and probe fixtures across a full incident."""
from contextlib import ExitStack
import errno
import hashlib
import json
from pathlib import Path
import signal
import unittest
from unittest.mock import patch

from fakes import make_service
from netguard import claude, config, events, flow_cut, freeze, held_sockets, paths, policy, procs
from netguard import recovery, service, session_actions, state, strict
from test_freeze import row, MAIN, CLI, WEB

PIN = config.DEFAULTS["bypass_probe_targets"][0]  # synthetic fixture only, never contacted
ALT = "203.0.113.14"
ROOT = "/Applications/Claude.app"
EMBED = "/Users/test/Library/Application Support/Claude/claude-code-fixed/a/claude"
HELP = ROOT + held_sockets.HELPER
ARGS = [HELP, "--type=utility", "--utility-sub-type=network.mojom.NetworkService"]
MODELS = {10: (MAIN, 1), 11: (HELP, 10), 12: (EMBED, 10), 13: (CLI, 1), 14: ("/bin/zsh", 13),
          15: ("/usr/bin/python3", 12), 16: (WEB, 1), 17: (MAIN, 1), 18: (HELP, 17),
          21: (EMBED, 10), 22: ("/bin/sh", 21), 23: ("/bin/sh", 15),
          19: ("/usr/bin/true", 10), 20: ("/Applications/NetGuard.app/Contents/MacOS/NetGuard", 10)}


def quiet(*_):
    pass


class Lab:
    def __init__(self, *ids, action="pause"):
        self.action = action
        self.ids = ids
        self.signals, self.tab, self.live = [], {}, set()
        self.ignore_cont, self.delay_kill = set(), set()
        self.hook = None

    def __enter__(self):
        self.stack = ExitStack()
        try:
            self.add(*self.ids)
            patching = self.stack.enter_context
            patching(patch.object(procs, "current", side_effect=lambda pid, **_: self.tab.get(pid)))
            patching(patch.object(procs.os, "kill", side_effect=self.signal))
            patching(patch.object(procs.os, "getpid", return_value=77889))
            patching(patch.object(freeze, "_boot", return_value="00000000-1111-2222-3333-444444444444"))
            patching(patch.object(held_sockets, "_sockets", side_effect=self.socket))
            patching(patch.object(held_sockets, "_gone", side_effect=lambda r: r["pid"] not in self.tab))
            original = held_sockets.before_release
            patching(patch.object(held_sockets, "before_release",
                                  side_effect=lambda m, **kw: original(m, **dict(kw, seconds=0))))
            tc = unittest.TestCase()
            self.stack.callback(tc.doCleanups)
            self.s, self.pf, self.p, self.c, *_ = make_service(
                tc, whitelist=[PIN, ALT], proxy_down="block", exit_check="claude",
                claude_cleanup="desktop", claude_risk_action=self.action,
                require_claudeguard=False, require_global_mode=True)
            self.p.egress_ip = self.p.claude_ip = self.p.cg["ip"] = PIN
            self.s._killer = None
            self.s.engine = self.engine()
            self.s.sessions._manager = freeze.Hold(self.s.engine)
            config.save(self.s.cfg)
            self.s.reload_config()
            self.s.enable(out=quiet)
            self.s.tick()
            strict.enroll(self.s, hashlib.sha256(PIN.encode("ascii")).hexdigest())
            self.advance()
            assert self.grant() and not self.signals
            return self
        except BaseException:
            self.stack.close()
            raise

    def __exit__(self, *exc):
        self.stack.close()

    def add(self, *ids):
        for i in ids:
            self.tab[i] = row(i, *MODELS[i])

    def drop(self, *ids):
        for i in ids:
            self.tab.pop(i, None)
            self.live.discard(i)
            for r in self.tab.values():
                if r["ppid"] == i:
                    r["ppid"] = 1

    def engine(self):
        return claude.Engine(self.s.cfg, snapshot=lambda: list(self.tab.values()),
                             args_of=lambda pid: ARGS if pid in (11, 18) else [], roots=lambda: [ROOT],
                             clock=self.c, store=paths.CLAUDE_TRACKED)

    def controller(self):
        return service.Service(cfg=self.s.cfg, probes=self.p, pf=self.s.pf, clock=self.c,
                               notifier=quiet, sleeper=self.c.advance, engine=self.engine())

    def signal(self, pid, sig):
        if pid not in self.tab:
            raise ProcessLookupError()
        if not sig:
            return
        self.signals.append((pid, sig))
        assert pid not in {16, 20}, "browser or guard signalled"
        if sig == signal.SIGSTOP:
            self.tab[pid]["stopped"] = True
        if sig == signal.SIGCONT and pid not in self.ignore_cont:
            self.tab[pid]["stopped"] = False
        if sig in (signal.SIGKILL, signal.SIGTERM) and pid not in self.delay_kill:
            self.drop(pid)

    def socket(self, pid):
        if self.hook:
            self.hook(pid)
        return "tcp" if pid in self.live else False

    def advance(self, seconds=4):
        self.c.advance(seconds)
        return self.s.tick()

    def trigger(self, key="unverified"):
        self.s._fast_finding = {"key": key, "text": "模拟触发"}
        self.advance()
        self.blocked()

    def timeout(self):
        self.c.advance(31)
        self.s.sessions.enforce()
        self.p.claude_ip, self.p.empty_trace_timeout = None, True
        self.s.tick()
        self.p.claude_ip, self.p.empty_trace_timeout = PIN, False
        assert self.s._timeout_recovery
        self.blocked()

    def release(self):
        self.controller().release(out=quiet, require_enrolled=True)

    def blocked(self):
        st, g, grant = state.read_with_grant()
        assert st["claude_block"] and g["lockdown"] and not grant
        assert self.s.integrity(st)["complete"] and "ng_claude" in self.pf.anchor_text

    def grant(self):
        st, g, grant = state.read_with_grant()
        if grant:
            assert grant == policy.flow_grant(st, g, self.s.cfg, self.s._cfg_stamp, self.c())
            assert not st["claude_block"] and not g["lockdown"] and not st.get("session_hold")
        return bool(grant)

    def status(self):
        return self.s.write_status()

    def marked(self, sig):
        return [pid for pid, sent in self.signals if sent == sig]

    def resume(self):
        self.release()
        self.blocked()
        self.advance()
        assert self.grant() and not self.s.sessions.pending()


class RecoveryCycle(unittest.TestCase):
    def test_warm_daemon_rechecks_stamp_without_clearing_target_or_touching_desktop(self):
        with Lab(10, 11, 16) as lab:
            lab.s.set_cleanup("full", out=quiet)
            lab.advance()
            self.assertTrue(lab.grant())
            base = lab.pf.anchor_text
            st, guard, old = state.read_with_grant()
            before = config.load()
            lab.s.set_cleanup("desktop", out=quiet)
            self.assertEqual(config.load(), dict(before, claude_cleanup="desktop"))
            lab.s = lab.controller()
            recovery.restart(lab.s)
            self.assertNotEqual(old, policy.flow_grant(st, guard, lab.s.cfg, lab.s._cfg_stamp, lab.c()))
            self.assertEqual(strict.target(lab.s.cfg), PIN)
            lab.advance()
            self.assertTrue(lab.grant())
            self.assertEqual(lab.pf.anchor_text, base)
            self.assertFalse(lab.signals)
            lab.trigger()
            lab.resume()
            self.assertEqual(set(lab.marked(signal.SIGCONT)), {10, 11})
            self.assertFalse(lab.marked(signal.SIGKILL))

    def test_select_embedded_only_and_do_not_restart_or_kill_other_families(self):
        with Lab(10, 11, 12, 13, 14, 16, 20) as lab:
            lab.live.update({11, 12})
            lab.trigger()
            for n in range(1, 4):
                with self.assertRaises(service.UserError):
                    lab.release()
                status = lab.controller().write_status()
                self.assertEqual(status["session_count"], 5)
                self.assertIn("内置 Code", status["session_wait_reason"])
                self.assertEqual(status["session_attempts"], n)
                lab.blocked()
            refused = [e["detail"] for e in events.read() if e["type"] == "session_waiting"]
            self.assertEqual([r["attempt"] for r in refused], [1, 2, 3])
            self.assertEqual(len({r["incident"] for r in refused}), 1)
            choices = status["session_choices"]
            self.assertNotIn("/Users/", json.dumps(choices))
            self.assertEqual(len(choices), 3)
            choice = next(x for x in choices if x["kind"] == "embedded")
            self.assertTrue(choice["blocked"])
            session_actions.close(lab.controller(), choice["ticket"], quiet)
            lab.blocked()
            self.assertEqual(lab.marked(signal.SIGKILL), [12])
            self.assertFalse(lab.marked(signal.SIGCONT))
            with self.assertRaises(service.UserError):
                session_actions.close(lab.controller(), choice["ticket"], quiet)
            lab.advance()
            self.assertEqual(lab.marked(signal.SIGKILL), [12, 11])
            self.assertEqual(lab.marked(signal.SIGCONT), [10, 13, 14])
            self.assertTrue(lab.grant())

    def test_cli_status_drops_old_summary_as_soon_as_any_blocker_exits(self):
        for multiple in (False, True):
            with self.subTest(multiple=multiple), Lab(10, 11, 12, 13, 14, 15, 16) as lab:
                lab.live.add(12)
                if multiple:
                    lab.live.add(13)
                lab.trigger()
                with self.assertRaises(service.UserError):
                    lab.release()
                before = lab.controller().write_status()
                self.assertIn("内置 Code", before["session_wait_reason"])
                target = next(a for a in before["session_choices"] if a["kind"] == "embedded")
                session_actions.close(lab.controller(), target["ticket"], quiet)
                immediate = lab.controller().write_status()
                self.assertEqual(immediate["session_count"], 4)
                self.assertNotIn("session_wait_reason", immediate)
                self.assertIn("暂停名单已变化", immediate["session_note"])
                self.assertEqual(immediate["session_stage"], "recheck")
                self.assertEqual(immediate["session_until"], before["session_until"])
                lab.blocked()
                lab.advance()
                if multiple:
                    lab.blocked()
                    self.assertIn("独立 Code", lab.status()["session_wait_reason"])
                    self.assertNotIn("内置 Code", lab.status()["session_wait_reason"])
                    lab.live.clear()
                    lab.advance()
                self.assertTrue(lab.grant())
                self.assertEqual(lab.marked(signal.SIGKILL), [12, 15])

    def test_close_scope_requires_current_console_identity_and_exact_family(self):
        with Lab(10, 12, 13, 16) as lab:
            lab.trigger()
            ticket = next(x["ticket"] for x in lab.status()["session_choices"] if x["kind"] == "desktop")
            lab.p.user = ("other", 502)
            self.assertFalse(lab.status()["session_choices"])
            with self.assertRaises(service.UserError):
                session_actions.close(lab.s, ticket, quiet)
            lab.p.user = ("alice", 501)
            lab.drop(10)
            lab.add(17, 18)
            lab.s.sessions.enforce()
            for invalid in (ticket, None, "10", "a" * 64 + "\\n", "all", "a" * 64):
                with self.assertRaises(service.UserError):
                    session_actions.close(lab.s, invalid, quiet)
            choices = lab.status()["session_choices"]
            new = next(x for x in choices if x["kind"] == "desktop")
            self.assertTrue(new["late"])
            old = next(x for x in choices if x["kind"] == "embedded")
            self.assertFalse(old["late"])
            session_actions.close(lab.controller(), old["ticket"], quiet)
            self.assertEqual(lab.marked(signal.SIGKILL), [12])
            lab.resume()
            self.assertEqual(set(lab.marked(signal.SIGCONT)), {13, 17, 18})

    def test_same_window_embedded_groups_do_not_share_a_close_ticket(self):
        with Lab(10, 12, 13, 15, 16, 21, 22) as lab:
            lab.trigger()
            lab.add(23)
            lab.live.add(23)
            lab.s.sessions.enforce()
            # Orphaned grandchild still belongs to the first embedded tree.
            lab.drop(15)
            lab.s.sessions.enforce()
            with self.assertRaises(service.UserError):
                lab.release()
            menu = lab.status()["session_choices"]
            self.assertEqual([m["kind"] for m in menu].count("embedded"), 2)
            self.assertEqual(len({m["ticket"] for m in menu}), len(menu))
            self.assertEqual(menu[0]["kind"], "embedded")
            self.assertTrue(menu[0]["blocked"])
            self.assertEqual(menu[0]["count"], 2)
            session_actions.close(lab.controller(), menu[0]["ticket"], quiet)
            self.assertEqual(set(lab.marked(signal.SIGKILL)), {12, 23})
            lab.blocked()
            lab.advance()
            self.assertTrue(lab.grant())
            self.assertEqual(set(lab.marked(signal.SIGCONT)), {10, 13, 21, 22})

    def test_reused_identity_or_woken_target_cannot_be_closed_from_an_old_menu(self):
        for changed in ({"start": (1900000000, 0)}, {"uid": 502}, {"stopped": False}, {"traced": True}):
            with self.subTest(changed=changed), Lab(13) as lab:
                lab.trigger()
                item = lab.status()["session_choices"][0]
                lab.tab[13].update(changed)
                with self.assertRaises(service.UserError):
                    session_actions.close(lab.controller(), item["ticket"], quiet)
                self.assertFalse(lab.marked(signal.SIGKILL))
                lab.blocked()

    def test_exit_during_process_or_descriptor_inspection_retains_siblings(self):
        for step in ("inventory", "descriptor", "late", "fd_error"):
            with self.subTest(stage=step), Lab(10, 12, 13, 16) as lab:
                lab.trigger()
                if step == "inventory":
                    def after_lookup():
                        lab.drop(10)
                        return list(lab.tab.values())
                    lab.s.engine.snapshot = after_lookup
                    lab.s.sessions.enforce()
                if step == "late":
                    lab.release()
                if step != "inventory":
                    def during_fd_read(pid):
                        if pid == 10:
                            lab.drop(pid)
                            if step == "fd_error":
                                raise OSError()
                    lab.hook = during_fd_read
                if step != "late":
                    lab.release()
                lab.advance()
                self.assertTrue(lab.grant())
                self.assertEqual(lab.marked(signal.SIGCONT), [12, 13])
                self.assertFalse(lab.marked(signal.SIGKILL))

    def test_delayed_cont_is_re_stopped_without_sibling_loss(self):
        with Lab(10, 12, 13, 16) as lab:
            lab.trigger()
            lab.release()
            lab.ignore_cont.add(12)
            lab.advance()
            lab.blocked()
            self.assertEqual(lab.marked(signal.SIGCONT), [10, 12, 13])
            self.assertFalse(lab.marked(signal.SIGKILL))
            self.assertTrue(all(lab.tab[i]["stopped"] for i in (10, 12, 13)))
            lab.ignore_cont.clear()
            lab.resume()

    def test_busy_journal_does_not_imply_lost_ownership(self):
        with Lab(10, 12, 13) as lab:
            lab.trigger()
            with freeze._locked(lab.engine()):
                lab.s.sessions.enforce()
            self.assertFalse(lab.marked(signal.SIGKILL))
            lab.resume()

    def test_slow_worker_remains_recorded_and_never_kills_windows(self):
        with Lab(10, 11, 13) as lab:
            lab.trigger()
            lab.live.add(11)
            lab.delay_kill.add(11)
            lab.release()
            lab.advance()
            lab.blocked()
            self.assertEqual(lab.marked(signal.SIGKILL), [11])
            self.assertEqual(lab.status()["session_count"], 3)
            lab.drop(11)
            lab.advance()
            self.assertEqual(lab.marked(signal.SIGCONT), [10, 13])
            self.assertTrue(lab.grant())

    def test_foreign_stops_and_other_console_users(self):
        with Lab(10, 12, 13, 14, 16) as lab:
            lab.tab[12]["stopped"] = True
            lab.tab[13].update(uid=502, ruid=502)
            lab.tab[14].update(uid=502, ruid=502)
            lab.trigger()
            self.assertEqual(lab.status()["session_count"], 3)
            self.assertEqual(sum(c["count"] for c in lab.status()["session_choices"]), 1)
            lab.resume()
            self.assertEqual(lab.marked(signal.SIGCONT), [10, 13, 14])
            self.assertTrue(lab.tab[12]["stopped"])

    def test_desktop_cleanup_cannot_end_independent_code(self):
        with Lab(10, 12, 13, 14, 15, 16) as lab:
            lab.trigger()
            lab.drop(10)
            lab.resume()
            lab.s.cleanup_claude()
            lab.c.advance(6)
            lab.s.cleanup_claude()
            self.assertEqual(set(lab.marked(signal.SIGTERM)), {12, 15})
            self.assertIn(13, lab.tab)
            self.assertIn(14, lab.tab)

    def test_auto_wait_survives_draining_not_new_risk(self):
        for change in ("drained", "pin", "risk", "route", "restart", "config", "expired", "rollback"):
            with self.subTest(change=change), Lab(10, 12, 13) as lab:
                lab.live.add(12)
                lab.timeout()
                lab.advance(6)
                lab.advance(6)
                lab.blocked()
                self.assertTrue(lab.s.read_guard()["session_request"]["auto"])
                lab.live.clear()
                if change == "pin":
                    Path(strict.path("target")).write_text("0" * 64)
                elif change == "risk":
                    lab.p.claude_ip = ALT
                elif change == "route":
                    lab.s._path_changed = True
                elif change == "restart":
                    lab.s = lab.controller()
                    recovery.restart(lab.s)
                elif change == "config":
                    config.save(lab.s.cfg)
                elif change == "expired":
                    lab.c.advance(90)
                elif change == "rollback":
                    lab.c.advance(-40)
                lab.advance()
                if change == "drained":
                    self.assertTrue(lab.grant())
                    self.assertEqual(lab.marked(signal.SIGCONT), [10, 12, 13])
                else:
                    lab.blocked()
                    self.assertFalse(lab.marked(signal.SIGCONT))
                    self.assertFalse(lab.s.read_guard().get("session_request"))

    def test_wait_is_not_a_sticky_cause_and_new_risk_survives_next_good_sample(self):
        with Lab(10, 12, 16) as lab:
            lab.trigger()
            lab.live.add(12)
            with self.assertRaises(service.UserError):
                lab.release()
            self.assertTrue(lab.status()["session_waiting"])
            lab.drop(10, 12)
            lab.s.sessions.enforce()
            self.assertFalse(lab.status().get("session_waiting"))
            lab.p.claude_ip = ALT
            lab.advance()
            lab.blocked()
            lab.p.claude_ip = PIN
            lab.advance()
            self.assertIn("出口", lab.status()["session_risk"])
            self.assertTrue(lab.status()["guard"]["manual_required"])
            self.assertEqual(lab.status()["session_count"], 0)
            self.assertFalse(lab.status().get("session_until"))
            self.assertIn("isolation_risk", [e["type"] for e in events.read()])
            lab.resume()

    def test_held_web_cannot_open_on_missing_tunnel_or_whitelisted_alternate(self):
        for fresh in (None, ALT, "192.0.2.51"):
            with self.subTest(fresh=fresh), Lab(16) as lab:
                lab.trigger()
                lab.release()
                lab.blocked()
                with patch.object(lab.p, "held_tun", return_value=fresh), \
                        patch.object(lab.s, "apply_rules", side_effect=AssertionError("opened PF too early")):
                    for _ in range(4):
                        lab.advance(5)
                        lab.blocked()
                lab.advance()
                if fresh is None:
                    self.assertTrue(lab.grant())
                else:
                    lab.blocked()
                    self.assertTrue(lab.s.read_guard()["manual_required"])
                self.assertFalse(lab.signals)

    def test_late_socket_and_crash_cannot_open_browser(self):
        for stage in ("late", "crash", "new risk", "expired", "pause"):
            with self.subTest(stage=stage), Lab(10, 13, 16) as lab:
                lab.trigger()
                lab.release()

                def change(*_):
                    if stage == "late":
                        lab.live.add(13)
                    elif stage == "crash":
                        raise RuntimeError("injected failure")
                    elif stage == "new risk":
                        lab.p.tun_id = "replacement"
                    elif stage == "expired":
                        lab.c.advance(31)
                    elif stage == "pause":
                        lab.s._path_changed = True
                    return PIN
                with patch.object(lab.p, "held_tun", side_effect=change), \
                        patch.object(lab.s, "apply_rules", side_effect=AssertionError("opened PF too early")):
                    lab.advance()
                lab.blocked()
                self.assertFalse(lab.marked(signal.SIGCONT))

    def test_manual_restart_of_daemon_never_preserves_an_old_request(self):
        with Lab(10, 13) as lab:
            lab.trigger()
            lab.release()
            replacement = lab.controller()
            recovery.restart(replacement)
            lab.s = replacement
            lab.advance()
            lab.blocked()
            self.assertFalse(lab.status().get("session_until"))
            self.assertFalse(lab.marked(signal.SIGCONT))
            lab.resume()

    def test_pf_retry_is_read_only_and_only_for_an_incomplete_snapshot(self):
        for stage, repeated in (("连接表读取", False), ("连接表复读", True), ("仍有旧连接", False),
                                ("精确撤销", False), ("连接归属", False)):
            with self.subTest(stage=stage, repeated=repeated), Lab(10, 12, 13) as lab:
                lab.trigger()
                results = [flow_cut.Failure(stage), flow_cut.Failure(stage) if repeated else 0]
                with patch.object(flow_cut, "revoke", side_effect=results) as probe:
                    lab.advance()
                lab.blocked()
                self.assertFalse(lab.marked(signal.SIGCONT))
                retry = stage in ("连接表读取", "连接表复读")
                self.assertEqual(probe.call_count, 2 if retry else 1)
                if retry:
                    self.assertTrue(probe.call_args.kwargs["read_only"])
                if not retry or repeated:
                    self.assertEqual(lab.marked(signal.SIGKILL), [10, 12, 13])
                    self.assertNotIn("session_hold", lab.s.read_state())
                else:
                    self.assertFalse(lab.marked(signal.SIGKILL))
                    lab.resume()

    def test_single_lost_record_recovers_only_through_verified_hold_pass(self):
        for loss in ("missing", "truncated"):
            with self.subTest(loss=loss), Lab(10, 12, 13) as lab:
                lab.trigger()
                primary = Path(freeze._path())
                if loss == "missing":
                    primary.unlink()
                else:
                    primary.write_bytes(b"{")
                with self.assertRaises(freeze.Error):
                    lab.s.sessions.manager().resume(lambda: True)
                lab.s.sessions.enforce()
                lab.blocked()
                self.assertFalse(lab.marked(signal.SIGKILL) or lab.marked(signal.SIGCONT))
                self.assertEqual(lab.status()["session_count"], 3)
                self.assertIn("journal_restored", [e["type"] for e in events.read()])
                lab.resume()

    def test_prior_request_does_not_survive_journal_repair(self):
        with Lab(10, 13, 16) as lab:
            lab.trigger()
            lab.release()
            Path(freeze._path()).unlink()
            lab.s.sessions.enforce()
            lab.advance()
            lab.blocked()
            self.assertFalse(lab.marked(signal.SIGCONT) or lab.marked(signal.SIGKILL))
            self.assertFalse(lab.s.read_guard().get("session_request"))
            lab.resume()

    def test_only_empty_reference_timeouts_can_wait_for_fresh_proof(self):
        for bad in ("timeout", "error", "mismatch"):
            with self.subTest(reason=bad), Lab(10, 13, 16) as lab:
                lab.trigger()
                lab.p.egress_ip = None
                lab.p.reference_retryable = bad != "error"
                if bad == "mismatch":
                    lab.p.claude_ip = ALT
                with self.assertRaises(service.UserError):
                    lab.release()
                lab.blocked()
                self.assertEqual(bool(lab.s.read_guard().get("session_request")), bad == "timeout")
                lab.advance()
                lab.blocked()
                self.assertFalse(lab.marked(signal.SIGKILL) or lab.marked(signal.SIGCONT))
                lab.p.egress_ip = lab.p.claude_ip = PIN
                lab.advance()
                if bad == "timeout":
                    self.assertTrue(lab.grant())
                else:
                    lab.blocked()

    def test_queued_tcp_remains_under_pf_until_a_fresh_check(self):
        for result in ("pending", "unknown", None):
            with self.subTest(queue=result), Lab(10, 13, 16) as lab:
                lab.trigger()
                lab.release()
                with patch.object(lab.p, "handoff_tcp", return_value=result):
                    lab.advance()
                    lab.blocked()
                    self.assertFalse(lab.marked(signal.SIGCONT))
                    self.assertEqual(lab.s.read_guard()["session_stage"], "transport_wait")
                lab.advance()
                self.assertTrue(lab.grant())
                self.assertEqual(lab.marked(signal.SIGCONT), [10, 13])

    def test_exact_tcp_denies_cut_only_the_stale_connection_after_release(self):
        with Lab(10, 13, 16) as lab:
            lab.trigger()
            lab.release()
            address = lab.s.read_state()["iso_addresses"][0]
            retired = [["198.18.0.1", 51055, address, 443]]
            with patch.object(lab.p, "handoff_tcp", return_value=retired):
                lab.advance()
            self.assertTrue(lab.grant())
            self.assertEqual(lab.s.read_state()["retired_tcp"], retired)
            self.assertIn('port = 51055', lab.pf.anchor_text)
            self.assertNotIn('label "ng_claude"', lab.pf.anchor_text)
            self.assertNotIn(address, json.dumps([e for e in events.read() if e["type"] == "tcp_retired"]))
            lab.trigger()
            self.assertIn("ng_retired_0", lab.pf.anchor_text)
            lab.resume()
            self.assertNotIn("ng_retired_0", lab.pf.anchor_text)

    def test_unverified_rule_load_cannot_be_reported_as_a_success(self):
        with Lab(10, 13, 16) as lab:
            lab.trigger()
            lab.release()
            address = lab.s.read_state()["iso_addresses"][0]
            retired = [["198.18.0.1", 51055, address, 443]]
            load = lab.s.pf.load
            def omit(text):
                load("\n".join(l for l in text.splitlines() if "ng_retired" not in l) if "ng_retired" in text else text)
            with patch.object(lab.p, "handoff_tcp", return_value=retired), patch.object(lab.s.pf, "load", side_effect=omit):
                lab.advance()
            lab.blocked()
            self.assertFalse(lab.marked(signal.SIGCONT))
            self.assertFalse(lab.s.read_guard().get("session_request"))
            self.assertIn("release_refused", [e["type"] for e in events.read()])

    def test_invalid_tunnel_response_cannot_become_a_retry(self):
        with Lab(10, 13, 16) as lab:
            lab.trigger()
            lab.release()
            with patch.object(lab.p, "held_tun", side_effect=ValueError("mixed response")):
                lab.advance()
            lab.blocked()
            self.assertFalse(lab.s.read_guard().get("session_request"))
            self.assertTrue(lab.s.read_guard()["manual_required"])
            lab.advance()
            lab.blocked()
            self.assertFalse(lab.marked(signal.SIGCONT))
            lab.resume()

    def test_no_journal_still_needs_independent_tunnel_proof(self):
        for result in (ALT, None):
            with self.subTest(result=result), Lab(16) as lab:
                lab.trigger("core")
                self.assertFalse(lab.s.sessions.pending())
                with patch.object(lab.p, "held_tun", return_value=result) as check:
                    with self.assertRaises(service.UserError):
                        lab.release()
                check.assert_called_once()
                lab.blocked()
                self.assertFalse(lab.signals)

    def test_dns_refresh_in_live_automatic_wait_requires_identical_protection(self):
        for changed in (False, True):
            with self.subTest(change=changed), Lab(10, 13, 16) as lab:
                lab.timeout()
                lab.live.add(13)
                lab.advance()
                lab.advance()
                self.assertTrue(lab.s.read_guard()["session_request"]["auto"])
                lab.live.clear()
                if changed:
                    lab.p.fake_ips = ["198.18.17.30"]
                lab.advance(55)
                if changed:
                    lab.blocked()
                    self.assertFalse(lab.marked(signal.SIGCONT))
                else:
                    self.assertTrue(lab.grant())

    def test_limbo_between_kill_and_zombie_does_not_remove_a_live_process(self):
        for slow in (False, True):
            with self.subTest(pending=slow), Lab(10, 13, 16) as lab:
                lab.trigger()
                choice = next(c for c in lab.status()["session_choices"] if c["kind"] == "cli")
                if slow:
                    lab.delay_kill.add(13)
                with patch.object(held_sockets, "_gone", side_effect=(
                        OSError(errno.EAGAIN, "not yet") if slow else [OSError(errno.EAGAIN, "not yet"), True])):
                    if slow:
                        with self.assertRaises(service.UserError):
                            session_actions.close(lab.controller(), choice["ticket"], quiet)
                    else:
                        session_actions.close(lab.controller(), choice["ticket"], quiet)
                self.assertEqual(lab.status()["session_count"], 2 if slow else 1)
                self.assertEqual(lab.marked(signal.SIGKILL), [13])
                lab.blocked()

    def test_untrusted_journal_never_reports_false_release(self):
        for loss in ("witness", "both", "lost_pair", "mode"):
            with self.subTest(loss=loss), Lab(10, 12, 13) as lab:
                lab.trigger()
                primary = Path(freeze._path())
                witness = Path(freeze._path() + ".required")
                if loss == "witness":
                    witness.unlink()
                elif loss == "lost_pair":
                    primary.unlink()
                    witness.unlink()
                    self.assertTrue(lab.s.sessions.pending())
                    with self.assertRaises(freeze.Error):
                        lab.s.sessions.manager().resume(lambda: True)
                elif loss == "both":
                    primary.write_bytes(b"{")
                    witness.write_bytes(b"?")
                else:
                    primary.chmod(0o644)
                lab.s.sessions.enforce()
                lab.advance()
                for _ in range(2):
                    with self.assertRaises(service.UserError):
                        lab.release()
                    lab.blocked()
                self.assertFalse(lab.marked(signal.SIGCONT))
                self.assertNotIn("release", [e["type"] for e in events.read()])

    def test_repeated_network_cycles_retain_session_identity(self):
        with Lab(10, 12, 13, 14, 16) as lab:
            for n in range(1, 13):
                lab.timeout()
                lab.advance()
                lab.advance()
                lab.blocked()
                lab.advance()
                self.assertTrue(lab.grant())
                self.assertEqual(lab.status()["guard"]["triggers"], n)
            self.assertEqual(len(lab.marked(signal.SIGCONT)), 48)
            self.assertFalse(lab.marked(signal.SIGKILL))

    def test_210_mixed_scenarios(self):
        groups = {"web": [16], "desktop": [10, 11, 16], "embedded": [10, 11, 12, 15, 16],
                  "cli": [13, 14, 16], "joint": [10, 11, 12, 13, 14, 15, 16], "orphans": [12, 13, 16]}
        counts = dict(exit=0, wait=0, late=0, restored=0)
        for key in ("unverified", "exit_changed", "egress_claude", "tun", "core"):
            for group, ids in groups.items():
                for fault in ("healthy", "reference", "other", "unknown", "socket", "late", "unreadable"):
                    with self.subTest(cause=key, group=group, fault=fault), Lab(*ids) as lab:
                        lab.trigger(key)
                        hold = key in ("unverified", "exit_changed", "egress_claude")
                        self.assertEqual(bool(lab.s.read_state().get("session_hold")), hold)
                        if not hold:
                            self.assertEqual(set(lab.marked(signal.SIGKILL)), set(ids) - {16})
                        if fault == "reference":
                            lab.p.egress_ip = None
                        if fault in ("other", "unknown"):
                            lab.p.claude_ip = ALT if fault == "other" else "192.0.2.55"
                        if fault == "socket":
                            lab.live.update(set(ids) - {16})
                        if fault == "unreadable":
                            def unreadable(_):
                                raise OSError()
                            lab.hook = unreadable
                        if fault in ("reference", "other", "unknown"):
                            with self.assertRaises(service.UserError):
                                lab.release()
                            lab.blocked()
                            counts["exit"] += 1
                        elif hold and group != "web" and fault in ("socket", "unreadable"):
                            with self.assertRaises(service.UserError):
                                lab.release()
                            lab.blocked()
                            counts["wait"] += 1
                        else:
                            lab.release()
                            self.assertFalse(lab.grant())
                            if hold:
                                lab.blocked()
                            if fault == "late":
                                lab.p.claude_ip = ALT
                            lab.advance()
                            if fault == "late":
                                lab.blocked()
                                counts["late"] += 1
                            else:
                                self.assertTrue(lab.grant())
                                if hold:
                                    self.assertEqual(set(lab.marked(signal.SIGCONT)), set(ids) - {16})
                                counts["restored"] += 1
                                continue
                        self.assertFalse(lab.marked(signal.SIGCONT))
        self.assertEqual(counts, dict(exit=90, wait=30, late=30, restored=60))
