"""Before install in the disposable integration VM only.

The real PF API receives production isolation and checked release transitions.
All identities, process actions, clock, routes, application probes and exits are
synthetic. No external receiver, network service or client is started here.
"""
import os
from pathlib import Path
import signal
import sys
from unittest.mock import patch


class GuestDeadline(BaseException):
    """Escape even a service-level retry, then run the guest's PF cleanup."""


def main():
    here = Path(__file__).resolve().parent
    sys.path.insert(0, str(here))
    from route_approval import hosted, require
    require(hosted() and len(sys.argv) == 1 and not os.path.lexists("/Library/NetGuard"),
            "expected clean hosted Mac")
    sys.path.insert(0, str(here.parent / "tests"))
    from test_release_target import A, B, ReleaseTarget, digest, quiet
    from netguard import paths, pfrules, state, util
    from netguard.service import UserError

    case = ReleaseTarget()
    try:
        case.setUp()
        svc, probes, pf = case.svc, case.p, pfrules.PF()
        root = Path(paths.STATE).resolve().parent
        require(root.stat().st_uid == 0 and not root.stat().st_mode & 0o077
                and root != Path("/Library/NetGuard")
                and all(Path(f).resolve().parent == root for f in (
                    paths.ANCHOR_FILE, paths.TOKEN, paths.CONFIG, paths.GUARD, paths.LOCK,
                    case.target, case.bound)), "unsafe test directory")
        # Complete all synthetic initialization before accessing the empty
        # integration anchor. Never let the fake token reach a real PF call.
        case.lock()
        svc.clear_token()
        require(not pf.anchor_rules().strip() and paths.ANCHOR == "com.apple/zz.NetGuard",
                "nonempty integration anchor")
        enabled, base = pf.enabled(), pf.main_rules()
        stage = "installation"

        def deadline(*_):
            raise GuestDeadline(stage)

        require(signal.getsignal(signal.SIGALRM) == signal.SIG_DFL, "unexpected alarm handler")
        signal.signal(signal.SIGALRM, deadline)
        print("OBS release fixture starting from empty anchor", flush=True)
        token = pf.acquire_token(None)
        try:
            signal.alarm(35)
            svc.write_token(token)
            svc.pf = pf
            with util.StateLock():
                current, guard = state.read()
                svc.refresh_rules(current)

            def verify(isolated):
                current, guard, grant = state.read_with_grant()
                require(current["claude_block"] is guard["lockdown"] is isolated
                        and current["killswitch"] and not grant and svc.token_live()
                        and svc.read_token() == token and svc.integrity(current)["complete"]
                        and (('label "ng_claude"' in pf.anchor_rules()) == isolated)
                        and pf.main_rules() == base, "unexpected release or kernel state")
                if isolated:
                    require(set(pf.table_addresses()) == set(probes.fake_ips), "lost isolation table")

            verify(True)
            stage = "denied pairs"
            print("OBS release fixture checked initial isolation", flush=True)
            apply = svc.apply_rules
            loads = []

            def replace(gid, candidate):
                fp = apply(gid, candidate)
                deny = candidate["claude_block"]
                loads.append(deny)
                if not deny:
                    require('label "ng_claude"' not in pf.anchor_rules()
                            and state.read()[0]["claude_block"], "missing actual transition")
                    util.write_text(str(case.bound), digest(A) + "\n", mode=0o600)
                return fp

            with patch.object(svc, "apply_rules", side_effect=replace):
                for probes.egress_ip, probes.claude_ip in ((B, B), (A, B), (B, A), (None, A)):
                    with case.assertRaises(UserError):
                        svc.release(out=quiet)
                    require(not loads, "early rule replacement")
                    verify(True)
                stage = "registration change"
                print("OBS release fixture checked all denied pairs", flush=True)
                probes.egress_ip = probes.claude_ip = A
                with case.assertRaises(UserError):
                    svc.release(out=quiet)
                require(loads == [False, True], "missing compensating reload")
                verify(True)
            stage = "fresh pair"
            print("OBS release fixture checked compensating reload", flush=True)
            svc.release(out=quiet)
            verify(False)
        finally:
            signal.alarm(0)
            try:
                pf.flush()
                pf.drop_claude_table()
            finally:
                pf.release_token(token)
            require(not pf.anchor_rules().strip() and pf.enabled() == enabled
                    and pf.main_rules() == base and not pfrules.token_in_references(token, pf.references()),
                    "guest PF restoration incomplete")
        print("PASS real PF retained isolation on missing or other allowed exits, restored rules and table "
              "after registration changed during release, fresh A/A released without grant. Synthetic exits.",
              flush=True)
    finally:
        case.doCleanups()


if __name__ == "__main__":
    try:
        main()
    except GuestDeadline as exc:
        raise SystemExit("FAIL release fixture deadline at " + str(exc)) from None
    except Exception as exc:
        tb = exc.__traceback__
        while tb:
            if tb.tb_frame.f_code.co_filename == __file__:
                print("OBS release fixture line", tb.tb_lineno, flush=True)
            tb = tb.tb_next
        raise SystemExit("FAIL release fixture " + type(exc).__name__) from None
