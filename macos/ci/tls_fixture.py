"""Guest-only TLS peer. No installed test CA and no external destination."""
from pathlib import Path
import ssl
import subprocess


def pair(d):
    path = Path(d)
    cert, key, cfg = map(lambda n: str(path / n), ("fixture.crt", "fixture.key", "fixture.cnf"))
    Path(cfg).write_text("[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=ext\n"
                         "[dn]\nCN=fixture.invalid\n[ext]\nsubjectAltName=DNS:fixture.invalid\n"
                         "basicConstraints=critical,CA:TRUE\n")
    subprocess.run(["/usr/bin/openssl", "req", "-x509", "-newkey", "rsa:2048", "-days", "1",
                    "-nodes", "-config", cfg, "-keyout", key, "-out", cert],
                   check=True, capture_output=True, timeout=15)
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(cert, key)
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client.load_verify_locations(cafile=cert)
    client.minimum_version = ssl.TLSVersion.TLSv1_2

    class FixtureContext:
        check_hostname, verify_mode = client.check_hostname, client.verify_mode

        def wrap_socket(self, stream, *, server_hostname, **kwargs):
            assert server_hostname == "claude.ai"
            return client.wrap_socket(stream, server_hostname="fixture.invalid", **kwargs)
    return server, client, FixtureContext
