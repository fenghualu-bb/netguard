"""Hosted, signed CLI regression. Only synthetic prompts, keys and loopback TLS.

One ClientScope survives all child launches. Interrupt it AFTER both observations on
a live connection and BEFORE the first byte of the Messages POST. This does not
claim to retract a POST that has already reached a receiver.
"""
import io
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import time


HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent), str(HERE.parent.parent)]
from mac_cli import message_response, request, require, response, test_directory
from cli_peer import arguments, check_socket_owner, client_env
from channel import Denied, Receiver, fixture_tls
from client_session import ClientGroup, ClientScope
from netguard import launcher


PLACEHOLDER = "local-test-placeholder"
DENIAL = b'{"type":"error","error":{"type":"permission_error","message":"fixture unavailable"}}'
TRACES = ("trace", "trace")
ALLOWED = ("initial", "restored")
FAILURES = {"wrong": ("unverified observation", TRACES[:1]),
            "missing": ("unverified observation", TRACES[:1]),
            "expired": ("deadline", TRACES),
            "peer": ("path or local hold", TRACES),
            "stale": ("paused", ()),
            "revoked": ("path or local hold", TRACES)}


def clean_runner():
    # Only inspect variable names and file existence on the hosted VM. Never
    # inspect a keychain, open a profile or propagate a runner environment.
    forbidden = ("CLAUDE", "ANTHROPIC", "BEDROCK_", "VERTEX_", "AWS_ACCESS_KEY",
                 "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE", "AWS_SHARED_CREDENTIALS",
                 "GOOGLE_APPLICATION_CREDENTIALS", "AZURE_CLIENT_SECRET", "AZURE_CLIENT_CERTIFICATE")
    require(not any(name.upper().startswith(forbidden) for name in os.environ),
            "provider environment present, refusing CLI fixture")
    homes = (Path.home(), Path.cwd())
    profiles = (".claude.json", ".claude", ".anthropic", ".config/claude", ".config/claude-code",
                ".aws/credentials", ".config/gcloud/application_default_credentials.json",
                "Library/Application Support/Claude")
    require(not any(os.path.lexists(p / name) for p in homes for name in profiles),
            "existing provider profile, refusing CLI fixture")


def reject_subscription_headers():
    # A parser control only. Do not launch OAuth, read tokens, or put a
    # subscription header in the CLI environment or on a socket.
    body = b'{"messages":[{"role":"user","content":"local test"}]}'
    for key in ("", "x-api-key: " + PLACEHOLDER + "\r\n"):
        data = ("POST /v1/messages HTTP/1.1\r\nanthropic-version: 2023-06-01\r\n"
                f"Authorization: Bearer {PLACEHOLDER}\r\n{key}Content-Length: {len(body)}\r\n\r\n")
        try:
            request(io.BytesIO(data.encode("ascii") + body))
        except RuntimeError as exc:
            require(str(exc) == "unexpected fixture authentication", "wrong header denial reason")
        else:
            raise RuntimeError("subscription header admitted")
    print("PASS local parser rejects synthetic authorization with and without the fixture key", flush=True)


class Guard:
    def __init__(self, a, b, context):
        self.a, self.b = a, b
        self.group = ClientGroup("127.0.0.1")
        self.peer_site = a
        self.peer = ClientScope(self.group, context, lambda: socket.create_connection(self.peer_site.address, 2))
        guard = self

        class ChallengedScope(ClientScope):
            def _valid(self, epoch, deadline):
                if guard.submitting:
                    guard.challenge()
                return super()._valid(epoch, deadline)

        self.scope = ChallengedScope(self.group, context, self.dial)
        self.delivered = []
        self.submitted = []
        self.children = set()

    def dial(self):
        if not self.submitting:
            return socket.create_connection(self.a.address, 2)
        self.dials += 1
        require(self.dials == 1, "upstream retry")
        host, port = self.origin.address
        require(host == ("::1" if self.origin is self.b else "127.0.0.1"), "loopback only")
        return socket.create_connection((host, port), timeout=3)

    def challenge(self):
        # Driver checks readiness before dialing, before TLS, before each
        # diagnostic, and once more just before sending the POST. Trigger
        # only after the second valid response on the live TLS connection.
        if (self.case in ("revoked", "expired", "peer")
                and len(self.origin.events) == self.offset + 2 and not self.interrupted):
            require(self.child.poll() is None, "CLI exited before the mid-session challenge")
            self.interrupted = True
            if self.case == "expired":
                time.sleep(2.1)  # longer than the exchange deadline but shorter than the readiness lease
            elif self.case == "peer":
                self.peer_site = self.b
                try:
                    self.peer.messages(secrets.token_hex(16), "/v1/messages", "2023-06-01", b"{}")
                except Denied as exc:
                    require(str(exc) == "unverified observation", "peer did not observe a mismatch")
                else:
                    raise RuntimeError("unverified peer submitted business")
            else:
                self.group.revoke()

    def exchange(self, original, tag):
        allowed = self.case in ALLOWED
        marker = None

        def at_origin(path, version, body):
            nonlocal marker
            require(allowed and marker is None and original == (path, version, body)
                    and tag in body and not any(old in body for old in self.submitted[:-1]),
                    "wrong, repeated or delayed CLI submission")
            self.delivered.append(tag)
            marker = secrets.token_hex(16).encode("ascii")
            return message_response(json.loads(body), marker.decode("ascii"))

        self.submitting = False
        self.a.fault = None
        if self.case == "peer":
            self.peer.recover()
        if self.case != "stale":
            before = len(self.a.events)
            self.scope.recover()
            samples = self.a.events[before:]
            require(len(samples) == 4 and all(e[2] == "trace" for e in samples)
                    and len({e[0] for e in samples}) == 2, "wrong recovery samples")
        self.origin.fault = "missing" if self.case == "missing" else None
        self.offset = len(self.origin.events)
        self.origin.messages = at_origin
        self.submitting = True
        try:
            mime, body = self.scope.messages(secrets.token_hex(16), *original)
        except Denied as exc:
            require(not allowed and str(exc) == FAILURES[self.case][0] and marker is None,
                    "unexpected channel refusal")
            mime, body = "application/json", DENIAL
        else:
            require(allowed and marker is not None, "business delivery without a current permission")
        events = self.origin.events[self.offset:]
        expected = TRACES + ("business",) if allowed else FAILURES[self.case][1]
        wanted = int(self.case != "stale")
        require(self.dials == wanted and tuple(e[2] for e in events) == expected
                and len({e[0] for e in events}) == wanted and all(e[1] == self.origin.address[0] for e in events),
                "receiver evidence disagrees with admission")
        require(self.interrupted == (self.case in ("expired", "revoked", "peer")), "missing late challenge")
        return response(allowed, mime, body), marker

    def exercise(self, tmp, case):
        clean_runner()
        self.case = case
        self.origin = self.b if case == "wrong" else self.a
        self.dials = 0
        self.interrupted = False
        tag = secrets.token_hex(16)
        self.submitted.append(tag.encode("ascii"))
        home, work, profile = (tmp / ("guard-" + case + "-" + suffix)
                               for suffix in ("home", "work", "profile"))
        for folder in (home, work, profile):
            folder.mkdir(mode=0o700)
            require(not any(folder.iterdir()), "expected a fresh CLI directory")

        with socket.socket() as gateway, socket.socket(socket.AF_INET6) as reserved:
            gateway.bind(("127.0.0.1", 0))
            port = gateway.getsockname()[1]
            require(port not in (self.a.address[1], self.b.address[1]), "listener port collision")
            # Seatbelt allows only this localhost port. Reserve its IPv6 twin
            # without listening, so the child cannot select a second service.
            reserved.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            reserved.bind(("::1", port))
            gateway.listen(1)
            gateway.settimeout(30)
            env = client_env(home, f"http://127.0.0.1:{port}")
            env["CLAUDE_CONFIG_DIR"] = str(profile)
            require(env.get("ANTHROPIC_API_KEY") == PLACEHOLDER and
                    not any("TOKEN" in name or "CREDENTIAL" in name or "PROXY" in name for name in env),
                    "fixture environment changed")
            args = arguments()
            require(args[-1] == "local test" and "--bare" in args and "--no-session-persistence" in args,
                    "expected CLI fixture arguments")
            args[-1] += " " + tag
            command = launcher.sandbox(port) + [str(tmp / "claude")] + args
            proc = self.child = subprocess.Popen(command, cwd=work, env=env, close_fds=True,
                                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                                stderr=subprocess.DEVNULL)
            try:
                require(proc.pid not in self.children, "client process identity reused")
                self.children.add(proc.pid)
                conn, peer = gateway.accept()
                with conn, conn.makefile("rb") as stream:
                    conn.settimeout(10)
                    check_socket_owner(peer, proc.pid, port)
                    original = request(stream)
                    require(self.submitted[-1] in original[2], "missing per-process prompt marker")
                    check_socket_owner(peer, proc.pid, port)
                    reply, marker = self.exchange(original, self.submitted[-1])
                    check_socket_owner(peer, proc.pid, port)
                    conn.sendall(reply)
                try:
                    output, _ = proc.communicate(timeout=20)
                except subprocess.TimeoutExpired:
                    raise RuntimeError("CLI timeout does not prove denial") from None
                if case in ALLOWED:
                    require(proc.returncode == 0 and marker in output, "CLI did not display fresh origin reply")
                else:
                    require(proc.returncode > 0, "CLI did not fail normally after explicit refusal")
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=4)
        print("PASS signed CLI", case, "message connections", self.dials, "no automatic upstream retry", flush=True)


def main():
    tmp = test_directory()
    clean_runner()
    launcher.verify_signature(tmp / "claude", True)
    reject_subscription_headers()
    server, client = fixture_tls(tmp)
    with Receiver(server, "127.0.0.1") as a, Receiver(server, "::1") as b:
        guard = Guard(a, b, client)
        for case in ("initial", "wrong", "missing", "expired", "revoked", "peer", "stale", "restored"):
            guard.exercise(tmp, case)
    require(len(guard.children) == 8 and len(set(guard.submitted)) == 8
            and guard.delivered == [guard.submitted[0], guard.submitted[-1]],
            "recovery replayed a withheld request")
    require(a.completed == 2 and b.completed == 0 and len(a.events) == 45 and len(b.events) == 2
            and all(e[2] == "trace" for e in b.events) and not guard.group._active
            and sum(e[2] == "business" for e in a.events + b.events) == 2,
            "unexpected final receiver evidence")
    print("PASS eight signed CLI processes: expiry, revocation and a peer mismatch prevented POST after two valid "
          "observations; recovery delivered only the fresh prompt", flush=True)


if __name__ == "__main__":
    main()
