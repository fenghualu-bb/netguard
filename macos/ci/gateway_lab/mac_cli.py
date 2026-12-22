"""Signed CLI -> child-only loopback gateway -> synthetic TLS receivers.

Only the hosted test-cli-peer.sh job supplies the verified binary. No external
API, account, SOCKS relay, system proxy, or system filter is involved here.
"""
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import stat
import subprocess
import sys


LIMIT = 1024 * 1024


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def test_directory():
    expected = dict(GITHUB_ACTIONS="true", GITHUB_EVENT_NAME="push",
                    GITHUB_REPOSITORY="fenghualu-bb/netguard",
                    GITHUB_REF="refs/heads/codex/single-egress-independent-20261222",
                    RUNNER_ENVIRONMENT="github-hosted", RUNNER_OS="macOS")
    require(all(os.environ.get(k) == v for k, v in expected.items())
            and os.environ.get("GITHUB_RUN_ID", "").isdigit()
            and sys.platform == "darwin" and os.geteuid() != 0
            and sys.flags.isolated and not sys.flags.optimize
            and not os.path.lexists("/Library/NetGuard"), "disposable macOS job only")
    tmp = Path(sys.argv[1]).resolve(strict=True)
    binary = tmp / "claude"
    require(tmp.parent == Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
            and tmp.name.startswith("ng-peer.") and tmp.is_dir() and binary.is_file()
            and not binary.is_symlink() and binary.stat().st_nlink == 1
            and all(p.stat().st_uid == os.getuid() and stat.S_IMODE(p.stat().st_mode) == 0o700
                    for p in (tmp, binary)), "expected the private signed CLI fixture")
    return tmp


def request(stream):
    line = stream.readline(8192).split()
    require(len(line) == 3 and line[0] == b"POST"
            and line[1] in (b"/v1/messages", b"/v1/messages?beta=true")
            and line[2] == b"HTTP/1.1", "expected the synthetic messages request")
    headers = http.client.parse_headers(stream)
    require(not headers.defects and headers.get_all("anthropic-version") == ["2023-06-01"],
            "unexpected messages protocol version")
    require(headers.get_all("x-api-key") == ["local-test-placeholder"]
            and not headers.get("Authorization"), "unexpected fixture authentication")
    lengths = headers.get_all("Content-Length", [])
    transfer = headers.get_all("Transfer-Encoding", [])
    if transfer:
        require(not lengths and len(transfer) == 1 and transfer[0].lower() == "chunked",
                "unexpected request framing")
        data = bytearray()
        for _ in range(1024):
            size = int(stream.readline(64).split(b";", 1)[0], 16)
            require(0 <= size <= LIMIT - len(data), "invalid chunk length")
            data.extend(stream.read(size))
            require(stream.read(2) == b"\r\n", "invalid chunk framing")
            if not size:
                break
        else:
            raise RuntimeError("too many chunks")
        body = bytes(data)
    else:
        require(len(lengths) == 1 and lengths[0].isdigit() and 0 < int(lengths[0]) <= LIMIT,
                "expected a bounded request body")
        body = stream.read(int(lengths[0]))
        require(len(body) == int(lengths[0]), "truncated request")
    payload = json.loads(body)
    require(isinstance(payload, dict) and isinstance(payload.get("messages"), list)
            and payload["messages"] and b"local test" in body, "missing synthetic CLI prompt")
    # The channel supplies its own fixed placeholder. Never forward client headers.
    return line[1].decode("ascii"), headers["anthropic-version"], body


def message_response(payload, marker):
    """The synthetic origin returns the marker as assistant text only."""
    def encode(data):
        return json.dumps(data, separators=(",", ":")).encode("ascii")

    msg = dict(id="msg_fixture", type="message", role="assistant", model=payload["model"],
               content=[], stop_reason=None, stop_sequence=None, usage=dict(input_tokens=1, output_tokens=0))
    if payload.get("stream") is True:
        events = [dict(type="message_start", message=msg),
                  dict(type="content_block_start", index=0, content_block=dict(type="text", text="")),
                  dict(type="content_block_delta", index=0, delta=dict(type="text_delta", text=marker)),
                  dict(type="content_block_stop", index=0),
                  dict(type="message_delta", delta=dict(stop_reason="end_turn", stop_sequence=None),
                       usage=dict(output_tokens=1)),
                  dict(type="message_stop")]
        body = b"".join(b"event: " + item["type"].encode() + b"\ndata: " + encode(item) + b"\n\n"
                        for item in events)
        return "text/event-stream", body
    return "application/json", encode(dict(msg, content=[dict(type="text", text=marker)],
                                           stop_reason="end_turn", usage=dict(input_tokens=1, output_tokens=1)))


def response(allowed, mime, body):
    require(mime in ("text/event-stream", "application/json"), "unexpected reply type")
    status = b"200 OK" if allowed else b"403 Forbidden"
    return (b"HTTP/1.1 " + status + b"\r\nConnection: close\r\nContent-Type: " + mime.encode("ascii")
            + b"\r\nContent-Length: %d\r\n\r\n" % len(body) + body)


def exercise(tmp, driver, allowed, receiver_ports, origin):
    from cli_peer import arguments, check_socket_owner, client_env
    from netguard.launcher import sandbox
    from channel import Denied

    home = tmp / ("channel-a" if allowed else "channel-b")
    home.mkdir(mode=0o700)
    with socket.socket() as gateway:
        gateway.bind(("127.0.0.1", 0))
        port = gateway.getsockname()[1]
        require(port not in receiver_ports, "gateway port overlaps an upstream")
        gateway.listen(4)
        gateway.settimeout(30)
        env = client_env(home, "http://127.0.0.1:%d" % port)
        command = sandbox(port) + [str(tmp / "claude")] + arguments()
        proc = subprocess.Popen(command, env=env, cwd=home, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE if allowed else subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, close_fds=True)
        try:
            conn, peer = gateway.accept()
            with conn, conn.makefile("rb") as stream:
                conn.settimeout(10)
                check_socket_owner(peer, proc.pid, port)
                original = request(stream)
                check_socket_owner(peer, proc.pid, port)
                marker = None

                def messages(path, version, body):
                    # Runs on the origin thread only after a complete Messages
                    # POST. Neither the CLI nor the gateway chooses its answer.
                    nonlocal marker
                    require(allowed and marker is None and original == (path, version, body),
                            "unexpected or repeated upstream request")
                    marker = secrets.token_hex(16)
                    return message_response(json.loads(body), marker)

                origin.messages = messages
                try:
                    mime, data = driver.messages(*original)
                except Denied as refusal:
                    # A timeout after the first GET is not a successful denial.
                    require(not allowed and marker is None and str(refusal) == "unverified observation",
                            "unexpected channel rejection")
                    mime = "application/json"
                    data = b'{"type":"error","error":{"type":"permission_error","message":"fixture unavailable"}}'
                else:
                    require(allowed and marker is not None, "unexpected channel delivery")
                conn.sendall(response(allowed, mime, data))
            if allowed:
                # Keep stdout private. An upstream receipt alone cannot prove
                # the real client decoded the JSON or streaming response.
                output, _ = proc.communicate(timeout=20)
                require(proc.returncode == 0 and marker.encode("ascii") in output,
                        "CLI did not successfully display the origin reply")
            else:
                # Refusal is verified at B. Some clients may retry locally.
                try:
                    proc.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    pass
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=3)


def main():
    tmp = test_directory()
    here = Path(__file__).resolve().parent
    sys.path[:0] = [str(here), str(here.parent), str(here.parent.parent)]
    from channel import Driver, Receiver, fixture_tls

    server_ctx, client_ctx = fixture_tls(tmp)
    with Receiver(server_ctx, "127.0.0.1") as a, Receiver(server_ctx, "::1") as b:
        ports = (a.address[1], b.address[1])

        def dial():
            # Never use an endpoint from the child request or its headers.
            host, port = selected.address[:2]
            require(host == ("::1" if selected is b else "127.0.0.1"), "non-loopback receiver")
            return socket.create_connection((host, port), timeout=5)

        selected = b
        driver = Driver("127.0.0.1", client_ctx, dial)
        exercise(tmp, driver, False, ports, b)
        require(not a.events and b.events, "failed to reach the mismatched receiver")
        selected = a
        exercise(tmp, driver, True, ports, a)
    require(b.completed == 0 and b.events
            and all(ip == "::1" and kind == "trace" for _, ip, kind in b.events),
            "mismatched receiver saw business data or no trace")
    require(a.completed == 1 and [kind for _, _, kind in a.events] == ["trace", "trace", "business"]
            and {ip for _, ip, _ in a.events} == {"127.0.0.1"}
            and len({cid for cid, _, _ in a.events}) == 1, "delivery not bound to the checked connection")
    print("PASS sandboxed signed CLI and loopback gateway: B trace only, A two traces and one POST "
          "on the same synthetic TLS connection, random origin reply displayed with exit 0", flush=True)


if __name__ == "__main__":
    main()
