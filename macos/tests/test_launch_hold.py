"""Offline fixtures for retaining the sandboxed child, never its old connections."""
import os
from pathlib import Path
import socket
import struct
import unittest
from unittest import mock

from fakes import make_service
from netguard import config, launcher, paths, policy, state, tunnel, util
from netguard.launch_gate import Gate, Refused


class SandboxHold(unittest.TestCase):
    def setUp(self):
        self.service, _, self.probes, self.clock, *_ = make_service(
            self, require_claudeguard=False, exit_check="claude", claude_cleanup="desktop")
        self.probes.cores[0]["start"] = (int(self.clock()) - 160, 1)
        self.probes.boot = int(self.clock()) - 300
        self.probes.flclash_ports = lambda *_: [7890]
        config.save(self.service.cfg)
        self.service.enable(out=lambda *_: None)
        self.service.tick()
        self.assertEqual(self.service.write_status()["phase"], "protected")
        self.gate = Gate(True, root=Path(paths.STATE).parent, owner=os.getuid(),
                         clock=self.clock, factory=lambda _: self.probes)
        self.first = self.gate.last_verified
        self.original = util.read_json(paths.STATE)
        self.old = mock.Mock(port=12345)
        self.worker = mock.Mock()
        self.worker.is_alive.return_value = False
        self.child = mock.Mock()
        self.child.poll.return_value = None

    def hold(self):
        current, guard = state.read()
        state.commit(dict(current, claude_block=True, session_hold=True),
                     dict(guard, lockdown=True, triggers=guard["triggers"] + 1))

    def reissue(self, visible=True):
        util.write_json(paths.STATE, self.original)
        self.clock.advance(7)
        self.service.tick()
        if visible:
            self.service.write_status()

    def reconnect(self):
        return launcher.reauthorize(self.gate, self.old, self.worker, self.child, self.first)

    def test_lock_and_post_release_both_require_new_grant(self):
        self.hold()
        for blocked in (True, False):
            current, guard = state.read()
            state.commit(dict(current, claude_block=blocked), dict(guard, lockdown=blocked))
            self.assertTrue(self.gate.hold_pending(self.first))
            with self.assertRaises(Refused):
                self.gate.verify()
        self.reissue(visible=False)
        self.assertTrue(self.gate.hold_pending(self.first))
        old = self.service.write_status()
        util.write_json(paths.STATUS, dict(old, phase="isolated", claude_block=True))
        self.assertTrue(self.gate.hold_pending(self.first))
        self.service.write_status()
        self.assertFalse(self.gate.hold_pending(self.first))
        self.gate.refresh()

    def test_only_a_new_binding_checked_relay_reuses_the_same_listener(self):
        self.hold()
        listener = self.old.listener
        listener.getsockname.return_value = (tunnel.LOCAL, self.old.port)
        self.old.discard.side_effect = lambda timeout: self.reissue() if timeout else None
        with mock.patch.object(tunnel, "check_exit") as check_exit:
            fresh = self.reconnect()
        check_exit.assert_called_once_with(self.gate)
        self.old.revoke.assert_called_once()
        self.assertEqual(self.old.discard.call_args_list, [mock.call(.2), mock.call(0)])
        self.assertIs(fresh.listener, listener)
        self.assertEqual(fresh.port, self.old.port)
        self.assertTrue(fresh.live())
        self.assertGreater(self.gate.last_verified, self.first)
        self.child.terminate.assert_not_called()
        fresh.close()

    def test_private_relay_loss_waits_offline_until_new_verified_sample(self):
        self.assertTrue(self.gate.hold_pending(self.first))
        self.old.discard.side_effect = lambda timeout: self.reissue() if timeout else None
        listener = mock.Mock()
        listener.getsockname.return_value = (tunnel.LOCAL, 12345)
        self.old.listener = listener
        with mock.patch.object(tunnel, "check_exit") as trace:
            restored = self.reconnect()
        self.old.revoke.assert_called_once()
        trace.assert_called_once_with(self.gate)
        self.assertGreater(self.gate.last_verified, self.first)
        self.assertTrue(restored.live())
        restored.close()

    def test_same_timestamp_does_not_hide_a_grant_or_binding_change(self):
        corrupt = dict(self.original, flow_grant={"version": 1})
        util.write_json(paths.STATE, corrupt)
        with self.assertRaises(Refused):
            self.gate.hold_pending(self.first)
        util.write_json(paths.STATE, self.original)
        self.gate.binding = ("replacement",) + self.gate.binding[1:]
        with self.assertRaises(Refused):
            self.gate.hold_pending(self.first)

    def test_early_revocation_before_the_lock_rejects_every_request(self):
        for pending in ("timeout_review_until", "resampling", "missing", "stalled"):
            with self.subTest(pending=pending):
                util.write_json(paths.STATE, self.original)
                current, guard = state.read()
                if pending == "timeout_review_until":
                    current[pending] = self.clock() + 8
                if pending == "missing":
                    guard["observations"].update(claude_egress=None, claude_egress_ok=False)
                if pending == "stalled":
                    self.clock.advance(policy.EXIT_TTL)
                else:
                    state.commit(current, guard, resampling=pending == "resampling")
                self.assertTrue(self.gate.hold_pending(self.first))
                with self.assertRaises(Refused):
                    self.gate.verify()

    def test_contradictory_or_unsignalled_lock_does_not_resume(self):
        for snapshot in (dict(self.original, session_hold=True), dict(self.original, session_hold=1),
                         dict(self.original, claude_block=True, flow_grant=None),
                         dict(self.original, flow_grant=None)):
            util.write_json(paths.STATE, snapshot)
            with self.assertRaises(Refused):
                self.gate.verify()
            with self.assertRaises((Refused, state.SnapshotError)):
                self.gate.hold_pending(self.first)

    def test_invalid_authorization_cannot_restore_forwarding(self):
        self.hold()
        self.old.discard.side_effect = lambda timeout: self.reissue()
        with mock.patch.object(tunnel, "check_exit", side_effect=Refused("wrong IP")), \
                mock.patch.object(tunnel, "Relay") as relay, self.assertRaises(Refused):
            self.reconnect()
        relay.assert_not_called()
        self.old.revoke.assert_called_once()

    def test_changed_path_or_port_cannot_use_the_original_sandbox(self):
        def changed(_):
            self.reissue()
            self.probes.flclash_ports = lambda *_: [3333]

        self.hold()
        self.old.discard.side_effect = changed
        with mock.patch.object(tunnel, "check_exit") as trace, self.assertRaises(Refused):
            self.reconnect()
        trace.assert_not_called()

    def test_permanent_listener_failure_never_reopens(self):
        self.hold()
        self.worker.is_alive.return_value = True
        with self.assertRaises(Refused):
            self.reconnect()
        self.old.revoke.assert_called_once()
        self.old.discard.assert_not_called()

    def test_holding_an_old_child_does_not_start_another_one_after_exit(self):
        self.hold()
        self.child.poll.side_effect = [None, 0]
        with mock.patch.object(tunnel, "check_exit") as trace:
            self.assertIsNone(self.reconnect())
        self.old.discard.assert_called_once_with(.2)
        trace.assert_not_called()

    def test_revocation_interrupts_both_sides_while_the_port_remains_reserved(self):
        local, remote, listener = mock.Mock(), mock.Mock(), mock.Mock()
        listener.getsockname.return_value = (tunnel.LOCAL, 23456)
        r = tunnel.Relay(self.gate, listener=listener)
        r.renew()
        r.streams[local] = remote
        r.revoke()
        for sock in (local, remote):
            self.assertEqual(sock.method_calls, [
                mock.call.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)),
                mock.call.close()])
            sock.shutdown.assert_not_called()
        self.assertFalse(r.streams)
        listener.close.assert_not_called()
        r.renew()
        self.assertFalse(r.live())
        r.close()
        listener.close.assert_called_once()

    def test_revocation_between_partial_writes_prevents_the_next_write(self):
        listener, client, proxy = mock.MagicMock(), mock.Mock(), mock.Mock()
        r = tunnel.Relay(self.gate, listener=listener)
        r.renew()
        r.streams[client] = proxy
        proxy.send.return_value = 1
        with mock.patch.object(tunnel.select, "select", side_effect=lambda *_: r.revoke()):
            with self.assertRaises(Refused):
                r.send(proxy, b"abc")
        proxy.send.assert_called_once()
        proxy.setblocking.assert_called_once_with(False)
        proxy.close.assert_called_once()
        client.close.assert_called_once()
        with self.assertRaises(Refused):
            r.send(proxy, b"new generation")
        proxy.send.assert_called_once()
        r.close()

    def test_queued_client_and_failed_linger_still_close_on_revoke(self):
        listener, client, proxy, queued = mock.MagicMock(), mock.Mock(), mock.Mock(), mock.Mock()
        r = tunnel.Relay(self.gate, listener=listener)
        r.renew()
        r.streams = {client: proxy, queued: None}
        client.setsockopt.side_effect = OSError("unavailable")
        r.revoke()
        r.revoke()
        for sock in (client, proxy, queued):
            sock.close.assert_called_once()
        self.assertFalse(r.live())
        listener.close.assert_not_called()
        r.close()

    def test_discard_only_closes_clients_and_never_starts_workers(self):
        listener, inbound = mock.Mock(), mock.Mock()
        listener.accept.return_value = (inbound, None)
        listener.getsockname.return_value = (tunnel.LOCAL, 23456)
        r = tunnel.Relay(self.gate, listener=listener)
        r.revoke()
        with mock.patch.object(tunnel.select, "select", side_effect=[([listener], [], []), ([], [], [])]), \
                mock.patch.object(tunnel, "connect") as upstream:
            r.discard(0)
        inbound.close.assert_called_once()
        upstream.assert_not_called()
        r.close()
