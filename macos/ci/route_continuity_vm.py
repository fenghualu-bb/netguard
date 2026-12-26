"""Additional cases for session_continuity.py's guarded empty Darwin guest.

Use the existing enrolled, fake-exit setup and real daemon state, PF anchor
and child processes. Replay synthetic datagrams without changing any route.
"""
from collections import deque
from unittest.mock import patch


class _Stream:
    def __init__(self, packets=()):
        self.packets = deque(packets)

    def recv(self, size):
        if not self.packets:
            raise BlockingIOError
        return self.packets.popleft()


def run(svc, pr, clock, check_alive, identities):
    from netguard import policy, prefix_guard, procs, route_events, state, strict
    from test_prefix_event import packet

    def check():
        snap, guard, grant = state.read_with_grant()
        assert grant and grant == policy.flow_grant(snap, guard, svc.cfg, svc._cfg_stamp, clock())
        assert not guard["lockdown"] and not guard["triggers"] and not snap["claude_block"]
        obs = guard["observations"]
        assert strict.target(svc.cfg) == obs["claude_egress"] == pr.claude_ip
        assert obs["tun_binding"] == pr.tun_id and not svc.inspector().confirm_path(dict(obs))
        assert svc.integrity(snap)["complete"] and svc.token_live()
        assert not svc.foreign_permits(tunnel=obs["tun"])
        assert svc.pf.anchor_rules() == base
        check_alive()
        assert all(procs.stopped_if_same(row) is False for row in identities.values())
        return grant

    # The first ordinary grant follows enrollment, not just the enable check.
    base = svc.pf.anchor_rules()
    clock.advance(1)
    svc.tick()
    assert svc.write_status()["flow_authorized"]
    issued = check()
    remove, add = packet(True), packet(False)
    pair = (remove, add)

    def prove(key):
        return prefix_guard.unchanged(svc, key)

    # Only the guest's nonexistent expired physical IPv6 prefix is substituted.
    # Every other check in prefix_guard, including actual PF readback, runs.
    with patch.object(prefix_guard, "local_proof", return_value=True) as proof:
        stream = _Stream()
        listener = route_events.RouteEvents(stream, prefix_check=prove)
        for _ in range(6):
            clock.advance(1)
            before = proof.call_count
            stream.packets.extend(pair * 4)
            assert not listener.interrupted() and not stream.packets
            assert proof.call_count > before and not listener.wait(0)
            assert check() == issued
        print("PASS 24 matching synthetic NDP pairs, unchanged grant age, real PF and original live PIDs")

        # A different route notification, an incomplete pair or lost path
        # must still wake the sampler. Observe the persisted withdrawal from
        # inside the existing synthetic probe before a new result is returned.
        def veto(name, packets, *, independent=False, replace_tun=False):
            grant = state.read_with_grant()[2]
            assert grant
            stream = _Stream(packets)
            listener = route_events.RouteEvents(stream, prefix_check=None if independent else prove)
            previous = pr.tun_id
            try:
                if replace_tun:
                    pr.tun_id = "guest-replaced-utun"
                assert listener.interrupted(), name
                assert not stream.packets
                svc._path_changed = listener.wait(0)
                assert svc._path_changed
            finally:
                # Even a transient replacement must retire the earlier grant.
                pr.tun_id = previous
            seen = []
            original = pr.claude_egress

            def sample(*args, **kwargs):
                seen.append(state.read_with_grant())
                return original(*args, **kwargs)

            clock.advance(1)
            with patch.object(pr, "claude_egress", side_effect=sample):
                svc.tick()
            assert seen and not svc._path_changed, name
            for snap, guard, active in seen:
                assert active is None and not guard["last_verified"] and not guard["observations"], name
                assert snap["killswitch"] and not snap["claude_block"]
            assert svc.write_status()["flow_authorized"]
            assert check()["verified"] > grant["verified"]
            print("PASS %s: revoked before the next probe and required a fresh grant" % name)

        change = add[:3] + b"\x03" + add[4:]  # Darwin RTM_CHANGE
        veto("interleaved RTM_CHANGE", (remove, change, add))
        veto("missing ADD", (remove,))
        veto("replaced TUN identity", pair, replace_tun=True)
        veto("unprivileged observer without proof callback", pair, independent=True)
        proof.return_value = False
        veto("missing local prefix evidence", pair)
        proof.return_value = True
        clock.advance(policy.EXIT_TTL)
        veto("expired grant", pair)
