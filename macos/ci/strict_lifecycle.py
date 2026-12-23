"""Real Darwin PF, installed service logic, synthetic proxy and elapsed time.

Only runs within the disposable integration job. The actual login, local
network profile and target are never imported. A temporary snapshot avoids
races with the unrelated baseline daemon tests in the same guest.
"""
import hashlib
import os
from pathlib import Path
import signal
import sys
import unittest
from unittest.mock import patch


def main():
    if not (os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
            and os.environ.get("RUNNER_OS") == "macOS" and os.environ.get("GITHUB_RUN_ID")
            and os.geteuid() == 0 and not os.path.exists("/Library/NetGuard/strict.target")
            and os.path.isfile("/tmp/ngci/prober-core")):
        raise SystemExit("Only for a disposable macOS integration guest")
    sys.path.insert(0, "/Library/NetGuard/lib")
    from netguard import config, paths, pfrules, service, state, strict, strict_probe
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tests"))
    import fakes
    from legacy_activation import activate_fixture

    case = unittest.TestCase()
    pf = pfrules.PF()
    if pf.anchor_rules().strip() or not service.__file__.startswith("/Library/NetGuard/lib/"):
        raise RuntimeError("dirty PF baseline or wrong source")
    target = config.DEFAULTS["bypass_probe_targets"][0]
    svc, _, pr, clock, _, _ = fakes.make_service(
        case, whitelist=[target], exit_check="claude", require_global_mode=True,
        require_claudeguard=False, proxy_down="block")
    svc.pf = pf
    pr.egress_ip = pr.claude_ip = target
    pr.cg["ip"] = target
    # Use the actual primary interface for parsing the permission. The
    # separate packet matrix verifies that packets really traverse a utun.
    import socket
    import subprocess
    with socket.socket(socket.AF_SYSTEM, socket.SOCK_DGRAM, socket.SYSPROTO_CONTROL) as tun:
        tun.connect("com.apple.net.utun_control")
        pr.tun = tun.getsockopt(socket.SYSPROTO_CONTROL, 2, 32).split(b"\0")[0].decode("ascii")
        route = subprocess.check_output(["/sbin/route", "-n", "get", target], text=True)
        interface = route.split("interface: ")[1].split()[0]
        source = subprocess.check_output(["/usr/sbin/ipconfig", "getifaddr", interface], text=True).strip()
        pin = dict(tun=pr.tun, peer_ips=[target], peer_port=24443, identity="fixture",
                   interface=interface, source_ip=source)

        def deadline(*_):
            raise RuntimeError("guest lifecycle deadline")

        signal.signal(signal.SIGALRM, deadline)
        signal.alarm(35)
        try:
            config.save(svc.cfg)
            svc.reload_config()
            svc.enable(out=lambda *_: None)
            svc.tick()
            prior_grant = state.read_with_grant()[2]
            assert prior_grant
            strict.enroll(svc, hashlib.sha256(target.encode("ascii")).hexdigest())
            assert state.read_with_grant()[2] is None
            snapshot = Path(paths.STATE)
            assert snapshot.parent != Path("/Library/NetGuard") and not strict.required()
            assert strict.target(svc.cfg) == target and os.path.isfile(strict.path("bound"))
            prior, saved = pf.anchor_rules(), snapshot.read_bytes()
            try:
                snapshot.write_bytes(b"{")
                assert strict._base_only(pf)
                strict.emergency(pf)
                assert not strict.required() and not os.path.lexists(strict.path("fault"))
                assert svc.write_status()["phase"] == "degraded"
                assert pf.anchor_rules() == prior and pf.enabled()
            finally:
                snapshot.write_bytes(saved)
            assert svc.integrity(state.read()[0])["complete"]
            print("PASS torn enrolled base snapshot: degraded status, no new whole-machine fence or PF change")
            with patch.object(strict_probe, "measure", return_value=pin), \
                    patch.object(strict_probe, "local", return_value=pin), \
                    patch.object(strict, "alive", return_value=True), patch.object(strict, "_lease_clock", side_effect=clock):
                before = state.read_with_grant(), pf.anchor_rules()
                with case.assertRaises(strict.Refused):
                    strict.change(svc, "on")
                assert not strict.required() and before == (state.read_with_grant(), pf.anchor_rules())
                assert svc.write_status()["egress_review"]["can_activate"] is False
                print("PASS fixed exit: unsupported gateway refusal leaves actual rules and snapshot unchanged")
                # Enrollment deliberately invalidates the previous base
                # grant. Neither restoration nor repaint can renew it.
                with case.assertRaisesRegex(strict.Refused, "完整的基础核验"):
                    activate_fixture(svc)
                assert not strict.required() and before == (state.read_with_grant(), pf.anchor_rules())
                clock.advance(1)
                svc.tick()
                _, checked, renewed = state.read_with_grant()
                assert renewed and renewed["verified"] > prior_grant["verified"]
                assert checked["observations"]["enrollment_stamp"] == strict.current_stamp()
                ready = state.read_with_grant(), pf.anchor_rules()
                with case.assertRaises(strict.Refused):
                    strict.change(svc, "on")
                assert not strict.required() and ready == (state.read_with_grant(), pf.anchor_rules())
                print("PASS enrollment withdrew prior grant, fresh sampler required, production activation still refused")
                activate_fixture(svc)
                assert "ng_strict_peer" in pf.anchor_rules()
                clock.advance(3)
                svc.tick()
                strict.inspect_deadline(svc)
                assert state.read_with_grant()[2]["ttl"] == strict.TTL
                print("PASS legacy fixture: real PF activation and lease renewal with synthetic exit")
                strict.change(svc, "pause")
                assert "ng_strict_" not in pf.anchor_rules() and "ng_block_all" in pf.anchor_rules()
                assert state.read_with_grant()[2] is None
                clock.advance(900)
                strict.inspect_deadline(svc)
                st, guard, grant = state.read_with_grant()
                assert guard["lockdown"] and not grant and "ng_strict_closed" in pf.anchor_rules()
                proof = svc.integrity(st)
                assert proof["complete"] and proof["table_match"], proof
                assert sorted(pf.table_addresses()) == sorted(pr.fake_ips)
                print("PASS strict service: pause expires to a real closed ruleset, no grant")
                strict.change(svc, "off")
                st, guard, grant = state.read_with_grant()
                assert strict.mode(st) == "off" and st["killswitch"] and guard["lockdown"] and not grant
                assert svc.integrity(st)["complete"] and "ng_strict_" not in pf.anchor_rules()
                print("PASS strict service: restore keeps isolation and base kill switch")
        finally:
            signal.alarm(0)
            pf.flush()
            if svc.read_token():
                pf.release_token(svc.read_token())
            case.doCleanups()


if __name__ == "__main__":
    main()
