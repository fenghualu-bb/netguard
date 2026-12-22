"""One-destination, private-namespace SOCKS5 CONNECT fixture for the TLS lab.

Only the PID 1 test coordinator can select the source, override BND.ADDR or
cut sessions. No route, firewall, DNS, TLS or user configuration is touched.
"""
import asyncio
import json
import os
import select
import socket
import struct
import subprocess
import sys


LISTEN = ("192.0.2.1", 10808)
DESTINATION = ("203.0.113.3", 24444)
CLIENT = "192.0.2.2"
SOURCES = {"A": "198.51.100.1", "B": "198.51.100.2"}
REPORTS = {**SOURCES, "zero": "0.0.0.0", "inside": "10.23.42.7"}


def check(ok, message):
    if not ok:
        raise RuntimeError(message)


class Relay:
    """Use with Relay(gw) as relay. Choices affect subsequent connections only."""

    def __init__(self, gw):
        self.gw = gw
        self.process = None

    def __enter__(self):
        from lab import check_environment
        check_environment()
        pid = self.gw.pid
        check(os.getpid() == 1 and pid.isdigit() and self.gw.child.poll() is None
              and os.stat(f"/proc/{pid}/ns/net").st_ino != os.stat("/proc/1/ns/net").st_ino,
              "requires a private gateway worker")
        self.process = subprocess.Popen(
            ["nsenter", f"--net=/proc/{pid}/ns/net", "--", sys.executable, "-IB",
             os.path.realpath(__file__), pid], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        try:
            check(self._read() == "ready", "relay failed to start")
        except BaseException:
            self.__exit__(*sys.exc_info())
            raise
        return self

    def _read(self):
        stream = self.process.stdout
        check(select.select([stream], [], [], 5)[0], "relay control timed out")
        line = stream.readline()
        check(line, "relay control unavailable")
        return json.loads(line)

    def _request(self, op, value=None):
        self.process.stdin.write(json.dumps([op, value]) + "\n")
        self.process.stdin.flush()
        return self._read()

    def choose(self, source):
        check(source in SOURCES, "fixture source must be A or B")
        return self._request("choose", source)

    def advertise(self, source):
        check(source is None or source in REPORTS, "unexpected test binding")
        return self._request("advertise", source)

    def cut(self):
        return self._request("cut")

    def stats(self):
        return self._request("stats")

    def __exit__(self, exc_type, exc, tb):
        proc = self.process
        try:
            proc.stdin.close()
            proc.wait(timeout=3)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            proc.stdout.close()
        if exc_type is None:
            check(proc.returncode == 0, "relay failed")


def response(code, address="0.0.0.0", port=0):
    return bytes((5, code, 0, 1)) + socket.inet_aton(address) + struct.pack("!H", port)


async def pipe(reader, writer):
    while True:
        data = await reader.read(65536)
        if not data:
            writer.write_eof()
            return
        writer.write(data)
        await writer.drain()


class _Fixture:
    def __init__(self):
        self.source, self.advertised = "A", None
        self.connections = {}
        self.counts = {"A": 0, "B": 0, "rejected": 0}

    async def negotiate(self, reader, writer, source, advertised):
        version, n = await reader.readexactly(2)
        if version != 5 or not n or 0 not in await reader.readexactly(n):
            writer.write(b"\x05\xff")
            await writer.drain()
            return None
        writer.write(b"\x05\x00")
        await writer.drain()
        version, command, reserved, family = await reader.readexactly(4)
        if version != 5 or reserved != 0:
            code = 1
        elif command != 1:
            code = 7
        elif family != 1:
            code = 8
        elif await reader.readexactly(6) != response(0, *DESTINATION)[4:]:
            code = 2
        else:
            # Never connect to a client-supplied address. The fixed receiver
            # must be reachable via the fixture's wan0 host route.
            try:
                upstream = await asyncio.open_connection(
                    *DESTINATION, family=socket.AF_INET, local_addr=(SOURCES[source], 0))
            except OSError:
                code = 5
            else:
                actual, port = upstream[1].get_extra_info("sockname")
                check(actual == SOURCES[source], "fixture source changed")
                writer.write(response(0, REPORTS[advertised] if advertised else actual, port))
                return upstream
        writer.write(response(code))
        await writer.drain()
        return None

    async def accept(self, reader, writer):
        if writer.get_extra_info("peername")[0] != CLIENT or len(self.connections) >= 12:
            self.counts["rejected"] += 1
            writer.close()
            return
        task = asyncio.current_task()
        source, advertised = self.source, self.advertised
        self.connections[task] = [writer]
        try:
            upstream = await asyncio.wait_for(self.negotiate(reader, writer, source, advertised), 3)
            if upstream is None:
                self.counts["rejected"] += 1
                return
            remote, outgoing = upstream
            self.connections[task].append(outgoing)
            self.counts[source] += 1
            await writer.drain()
            await asyncio.gather(pipe(reader, outgoing), pipe(remote, writer))
        except (OSError, asyncio.IncompleteReadError, asyncio.TimeoutError):
            pass
        finally:
            for endpoint in self.connections.pop(task):
                endpoint.close()

    async def cut(self):
        tasks = tuple(self.connections)
        for task in tasks:
            for endpoint in self.connections[task]:
                endpoint.transport.abort()
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    async def serve(self):
        loop = asyncio.get_running_loop()
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"lan0\0")
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(LISTEN)
        listener.listen(12)
        listener.setblocking(False)
        async with await asyncio.start_server(self.accept, sock=listener):
            print(json.dumps("ready"), flush=True)
            while True:
                line = await loop.run_in_executor(None, sys.stdin.readline)
                if not line:
                    break
                op, value = json.loads(line)
                if op == "choose" and value in SOURCES:
                    self.source = value
                elif op == "advertise" and (value is None or value in REPORTS):
                    self.advertised = value
                elif op == "cut":
                    await self.cut()
                elif op != "stats":
                    raise RuntimeError("invalid relay control")
                print(json.dumps(dict(self.counts, active=len(self.connections))), flush=True)
        await self.cut()


if __name__ == "__main__":
    sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
    from dhcp_lab import hosted
    hosted()
    check(len(sys.argv) == 2 and sys.argv[1].isdigit() and os.getppid() == 1, "requires lab PID 1")
    ns = os.stat("/proc/self/ns/net").st_ino
    check(ns == os.stat(f"/proc/{sys.argv[1]}/ns/net").st_ino != os.stat("/proc/1/ns/net").st_ino
          and {name for _, name in socket.if_nameindex()} == {"lo", "lan0", "wan0", "wan1"},
          "requires the existing isolated gateway")
    asyncio.run(_Fixture().serve())
