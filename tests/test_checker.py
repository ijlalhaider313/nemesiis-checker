#!/usr/bin/env python3
"""Offline tests for nemesiis_checker.py against mock HTTP servers on localhost.

usage: python3 tests/test_checker.py [<path to nemesiis_checker.py>] [<path to a reference PoC>]

With a reference PoC (the dinosn poc.py), the first two checks confirm that this
tool sends the same request. Without one they are skipped.
"""

import contextlib
import gzip
import os
import re
import http.server
import importlib.util
import io
import json
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
CHECKER = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "..", "nemesiis_checker.py")
REFERENCE = sys.argv[2] if len(sys.argv) > 2 else ""


def load(name, path):
    if not path:
        return None
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


checker = load("checker", CHECKER)
reference = load("reference", REFERENCE)

NONCE_RE = re.compile(r"X-NemesIIS%E2%80%9D\)=%E2%80%9C([0-9a-f]{8})")
requests_seen = []
fixed = {}  # server port -> mode, for servers that keep one behaviour
script = []  # list of behaviours, last one repeats


def run_main(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = checker.main(argv)
        except SystemExit as exit:
            code = exit.code
    return code, out.getvalue(), err.getvalue()


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):
        index = len(requests_seen)
        requests_seen.append(self.path)
        mode = fixed.get(self.server.server_address[1]) or (script[min(index, len(script) - 1)] if script else "vuln")
        nonce = NONCE_RE.search(self.path)
        nonce = nonce.group(1) if nonce else "00000000"
        if mode == "hang":
            time.sleep(4)
            return
        if mode == "close":
            self.close_connection = True
            return
        if mode == "escstatus":
            self.wfile.write(b"HTTP/1.1 200 OK\x1b[31mEVIL\r\nContent-Length: 0\r\n\r\n")
            return
        if mode == "interim":
            self.wfile.write(b"HTTP/1.1 100 Continue\r\n\r\n")
            mode = "vuln"
        if mode in ("echo404", "echo200", "slow500", "patched", "vuln", "vulnchunk", "headeronly", "gzip"):
            status, body, extra = {
                "echo404": (404, urllib.parse.unquote(self.path).encode(), {}),
                "echo200": (200, urllib.parse.unquote(self.path).encode(), {}),
                "slow500": (500, b"server error", {}),
                "patched": (400, b"bad request", {}),
                "vuln": (200, b"NEMESIIS-RCE:LAB-IIS\r\n", {"X-NemesIIS": nonce}),
                "vulnchunk": (200, b"NEMESIIS-RCE:LAB-IIS\r\n", {"X-NemesIIS": nonce}),
                "headeronly": (200, b"<html>rewritten</html>", {"X-NemesIIS": nonce}),
                "gzip": (200, b"NEMESIIS-RCE:LAB-IIS\r\n", {}),
            }[mode]
            if mode == "slow500":
                time.sleep(1)
            self.send_response(status)
            for name, value in extra.items():
                self.send_header(name, value)
            self.send_header("Content-Type", "text/html")
            if mode == "vulnchunk":
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                self.wfile.write(("%x\r\n" % len(body)).encode() + body + b"0\r\n\r\n")
            else:
                if mode == "gzip":
                    body = gzip.compress(body)
                    self.send_header("Content-Encoding", "gzip")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            return
        self.wfile.write(b"HTTP/1.1 555 ?\r\nContent-Length: 0\r\n\r\n")


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True


class ProxyHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):
        self.forward()

    def do_CONNECT(self):
        host, port = self.path.split(":")
        upstream = socket.create_connection((host, int(port)))
        # The handler loop must not read the tunnelled bytes as another request.
        self.close_connection = True
        self.rfile.close()
        self.send_response(200)
        self.end_headers()
        pipes = []

        def pump(src, dst):
            try:
                while True:
                    data = src.recv(65536)
                    if not data:
                        break
                    dst.sendall(data)
            except OSError:
                pass
            finally:
                for s in (src, dst):
                    with contextlib.suppress(OSError):
                        s.shutdown(socket.SHUT_RDWR)

        for src, dst in ((self.connection, upstream), (upstream, self.connection)):
            t = threading.Thread(target=pump, args=(src, dst), daemon=True)
            t.start()
            pipes.append(t)
        # The server shuts the socket down once this method returns.
        for t in pipes:
            t.join()

    def forward(self):
        host = self.headers["Host"].split(":")[0]
        port = upstream_port
        conn = socket.create_connection((host, port))
        line = ("GET " + self.path + " HTTP/1.1\r\nHost: " + self.headers["Host"]
                + "\r\nConnection: close\r\n\r\n").encode()
        conn.sendall(line)
        data = b""
        while True:
            chunk = conn.recv(65536)
            if not chunk:
                break
            data += chunk
        self.wfile.write(data)


def start(server):
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server.server_address[1]


failures = []

# Two ports held bound but never opened for listening: a connection to either is
# refused at once, and no mock server can be given one of them by accident.
dead_socks = [socket.socket(socket.AF_INET, socket.SOCK_STREAM) for _ in range(2)]
for dead_sock in dead_socks:
    dead_sock.bind(("127.0.0.1", 0))
dead_ports = [dead_sock.getsockname()[1] for dead_sock in dead_socks]


def expect(name, condition, detail=""):
    print(("PASS " if condition else "FAIL ") + name + ("" if condition else "  -> " + str(detail)[:300]))
    if not condition:
        failures.append(name)


def reset(modes):
    del requests_seen[:]
    del script[:]
    script.extend(modes)


server = Server(("127.0.0.1", 0), Handler)
upstream_port = start(server)
base = "http://127.0.0.1:%d" % upstream_port

# 1. Payload bytes equal the reference PoC that was tested on lab VMs.
if reference:
    same = all(checker.build_path("", d, "ab12cd34") == reference.path_universal(d, "ab12cd34")
               for d in checker.WINSXS_DIRS)
    expect("request path identical to reference PoC for every directory", same)
    expect("directory list identical to reference", list(checker.WINSXS_DIRS) == list(reference.WINSXS_DIRS))
else:
    print("SKIP request path identical to reference PoC (no reference given)")
    print("SKIP directory list identical to reference (no reference given)")

# 2. Vulnerable, plain.
reset(["vuln"])
code, out, err = run_main(["--target", base])
expect("vulnerable target: exit 0", code == 0, (code, out, err))
expect("vulnerable target: body evidence and hostname", "evidence=body hostname='LAB-IIS'" in out, out)
expect("vulnerable target: one request", len(requests_seen) == 1, len(requests_seen))

# 3. Vulnerable, chunked.
reset(["vulnchunk"])
code, out, err = run_main(["--target", base])
expect("chunked response: exit 0", code == 0, (code, out, err))

# 4. Header only.
reset(["headeronly"])
code, out, err = run_main(["--target", base])
expect("header-only evidence: exit 0", code == 0 and "evidence=header" in out, (code, out))

# 5. Echo of the URL must not count.
reset(["echo404"])
code, out, err = run_main(["--target", base, "--all"])
expect("echo of request in 404 body: exit 1", code == 1 and "VULNERABLE" not in out, (code, out))
expect("echo 404: all 21 names tried", len(requests_seen) == 21, len(requests_seen))
reset(["echo200"])
code, out, err = run_main(["--target", base, "--all"])
expect("echo of request in 200 body: exit 1", code == 1 and "VULNERABLE" not in out, (code, out))

# 6. Patched: 400 on every name.
reset(["patched"])
code, out, err = run_main(["--target", base])
expect("patched: exit 1", code == 1, (code, out, err))
expect("patched: stops after two 400s", len(requests_seen) == 2, len(requests_seen))
code, out, err = run_main(["--target", base, "--all"])
expect("patched with --all: exit 1, 21 requests", code == 1 and len(requests_seen) == 23, (code, len(requests_seen)))

# 7. Two 400s, then a hit on the third name.
reset(["patched", "patched", "vuln"])
code, out, err = run_main(["--target", base])
expect("400,400,hit: default stops with exit 1", code == 1 and len(requests_seen) == 2, (code, out))
reset(["patched", "patched", "vuln"])
code, out, err = run_main(["--target", base, "--all"])
expect("400,400,hit with --all: exit 0", code == 0 and len(requests_seen) == 3, (code, out))

# 8. Server closes before answering.
reset(["close"])
code, out, err = run_main(["--target", base])
expect("closed connections: exit 2, two attempts", code == 2 and len(requests_seen) == 2, (code, out, err))

# 9. Nothing listening.
dead = "http://127.0.0.1:%d" % dead_ports[0]
code, out, err = run_main(["--target", dead])
expect("connection refused: exit 2", code == 2 and err, (code, out, err))

# 10. Slow 500 (compiled as C#, say).
reset(["slow500"])
code, out, err = run_main(["--target", base, "--winsxs", checker.WINSXS_DIRS[0]])
expect("500: exit 1", code == 1, (code, out, err))

# 11. A hanging server returns in time.
reset(["hang"])
started = time.monotonic()
code, out, err = run_main(["--target", base, "--timeout", "1", "--winsxs", checker.WINSXS_DIRS[0]])
expect("hanging server: gives up after the deadline", code == 2 and time.monotonic() - started < 12,
       (code, time.monotonic() - started, out, err))

# 12. JSON output.
reset(["vuln"])
code, out, err = run_main(["--target", base, "--json"])
try:
    report = json.loads(out)
except ValueError:
    report = {}
expect("JSON: one object with the verdict", code == 0 and report.get("vulnerable") == [base]
       and report["targets"][0]["results"][0]["hostname"] == "LAB-IIS", (code, out))

# 13. Dry run sends nothing and prints one request per name.
reset(["vuln"])
code, out, err = run_main(["--target", base, "--dry-run"])
expect("dry run: prints 21 requests, sends nothing",
       code == 0 and out.count("GET /") == 21 and not requests_seen, (code, out.count("GET /"), len(requests_seen)))
expect("dry run: path prefix kept", "(X(A))/" in out, out)

# 14. Bad input is rejected.
for argv, label in (
    (["--target", base + "/?x=1"], "query string in target"),
    (["--target", base, "--winsxs", "../x"], "slash in directory name"),
    (["--target", base, "--winsxs", "a b"], "space in directory name"),
    (["--target", base, "--timeout", "0"], "zero timeout"),
    (["--target", "ftp://x/"], "unsupported scheme"),
    (["--target", "http://user:pw@127.0.0.1/"], "credentials in URL"),
):
    reset(["vuln"])
    code, out, err = run_main(argv)
    expect("rejected: " + label, code == 2 and not requests_seen, (code, out, err))

# 15. Control characters in the response do not reach the terminal raw.
reset(["vuln"])

orig = checker.parse_response
checker.parse_response = lambda raw: orig(raw.replace(b"LAB-IIS", b"LAB-IIS\x1b[31mX"))
code, out, err = run_main(["--target", base, "--verbose"])
checker.parse_response = orig
expect("verbose output escapes control characters", code == 0 and "\x1b[31m" not in out, repr(out))

# 16. Plain HTTP through a proxy.
proxy = Server(("127.0.0.1", 0), ProxyHandler)
proxy_port = start(proxy)
reset(["vuln"])
code, out, err = run_main(["--target", base, "--proxy", "127.0.0.1:%d" % proxy_port])
expect("http through proxy: exit 0", code == 0 and len(requests_seen) == 1, (code, out, err))

# 17. HTTPS direct: certificate check on, then --insecure.
subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                 "-subj", "/CN=localhost", "-keyout", "/tmp/nm_key.pem", "-out", "/tmp/nm_cert.pem"],
                check=True, capture_output=True)
tls_server = Server(("127.0.0.1", 0), Handler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain("/tmp/nm_cert.pem", "/tmp/nm_key.pem")
tls_server.socket = context.wrap_socket(tls_server.socket, server_side=True)
tls_port = start(tls_server)
tls_base = "https://localhost:%d" % tls_port
reset(["vuln"])
code, out, err = run_main(["--target", tls_base])
expect("https with bad certificate: exit 2", code == 2 and "CERTIFICATE" in err.upper(), (code, out, err))
reset(["vuln"])
code, out, err = run_main(["--target", tls_base, "--insecure"])
expect("https --insecure: exit 0", code == 0 and len(requests_seen) == 1, (code, out, err))
reset(["vuln"])
code, out, err = run_main(["--target", tls_base, "--insecure", "--proxy", "127.0.0.1:%d" % proxy_port])
expect("https through proxy (CONNECT): exit 0", code == 0 and len(requests_seen) == 1, (code, out, err))

# 18. Command line end to end.
reset(["vuln"])
done = subprocess.run([sys.executable, "-I", CHECKER, "--target", base], capture_output=True, text=True)
expect("script run from the shell: exit 0", done.returncode == 0 and "VULNERABLE" in done.stdout,
       (done.returncode, done.stdout, done.stderr))

reset(["interim"])
code, out, err = run_main(["--target", base])
expect("1xx interim response before the real one: exit 0", code == 0 and "evidence=body" in out, (code, out, err))

reset(["gzip"])
code, out, err = run_main(["--target", base])
expect("gzip-encoded body: exit 0 by body evidence", code == 0 and "evidence=body" in out, (code, out, err))

reset(["escstatus"])
code, out, err = run_main(["--target", base])
expect("escape sequence in the status line is not printed raw", code == 1 and "\x1b" not in out, (code, repr(out)))

reset(["hang"])
started = time.monotonic()
code, out, err = run_main(["--target", tls_base, "--insecure", "--timeout", "1",
                          "--winsxs", checker.WINSXS_DIRS[0]])
expect("https server that never answers: exit 2 in time", code == 2 and time.monotonic() - started < 12,
       (code, time.monotonic() - started, out, err))

# 19. A file of local targets.
patched = Server(("127.0.0.1", 0), Handler)
fixed[patched.server_address[1]] = "patched"
patched_base = "http://127.0.0.1:%d" % start(patched)
vuln_port = upstream_port
reset(["vuln"])
path = "/tmp/nm_targets.txt"
with open(path, "w") as handle:
    handle.write("# lab targets\n\n127.0.0.1:%d\n127.0.0.1:%d/   # same host again\n%s\n127.0.0.1:%d\nhttp://bad/?x=1\n"
                 % (vuln_port, vuln_port, patched_base, dead_ports[0]))
code, out, err = run_main(["--file", path])
lines = [line for line in out.splitlines() if line.startswith("target=")]
expect("file: exit 0 when one host is vulnerable", code == 0, (code, out, err))
expect("file: one line per target", len(lines) == 4, lines)
expect("file: bare host line taken as http:// and hit",
       any(line.startswith("target=http://127.0.0.1:%d VULNERABLE" % vuln_port) for line in lines), lines)
expect("file: duplicate removed, once only", sum("127.0.0.1:%d " % vuln_port in line for line in lines) == 1, lines)
expect("file: patched host reported as not confirmed",
       any(line.startswith("target=%s NOT CONFIRMED" % patched_base) for line in lines), lines)
expect("file: bad URL reported as error", "target=http://bad/?x=1 ERROR" in out, out)
expect("file: unreachable host reported as no response", "target=http://127.0.0.1:%d NO RESPONSE" % dead_ports[0] in out, out)
expect("file: summary lists the vulnerable host", "4 target(s) checked, 1 vulnerable" in out
       and out.rstrip().endswith("http://127.0.0.1:%d" % vuln_port), out[-200:])

reset(["vuln"])
code, out, err = run_main(["--file", path, "--json"])
try:
    report = json.loads(out)
except ValueError:
    report = {}
expect("file --json: vulnerable list and per-target reports", code == 0
       and report.get("vulnerable") == ["http://127.0.0.1:%d" % vuln_port]
       and len(report["targets"]) == 4 and report["targets"][1]["results"][0]["code"] == "400", out[:300])

reset(["vuln"])
code, out, err = run_main(["--file", path, "--winsxs", "a b"])
expect("file: bad --winsxs rejected before any request", code == 2 and not requests_seen, (code, out, err))

with open(path, "w") as handle:
    handle.write(patched_base + "\n")
reset(["vuln"])
reset(["vuln"])
code, out, err = run_main(["--file", path])
expect("file: exit 1 when no host is vulnerable", code == 1 and "NOT CONFIRMED" in out, (code, out, err))

with open(path, "w") as handle:
    handle.write("127.0.0.1:%d\n127.0.0.1:%d\n" % tuple(dead_ports))
code, out, err = run_main(["--file", path])
expect("file: exit 2 when no host answers", code == 2, (code, out, err))

for content, label in (("", "empty file"), ("# only comments\n", "only comments")):
    with open(path, "w") as handle:
        handle.write(content)
    reset(["vuln"])
    code, out, err = run_main(["--file", path])
    expect("file: " + label + " is an error", code == 2 and not requests_seen, (code, out, err))

reset(["vuln"])
code, out, err = run_main(["--file", "/tmp/nm_missing.txt"])
expect("file: missing file is an error", code == 2, (code, out, err))
reset(["vuln"])
code, out, err = run_main(["--file", path, "--target", base])
expect("file and --target together is a usage error", code == 2 and not requests_seen, (code, out))
reset(["vuln"])
code, out, err = run_main(["--target", base, "--file", "/tmp/nm_missing.txt"])
expect("--target and --file together is a usage error", code == 2 and not requests_seen, (code, out))

reset(["vuln"])
with open(path, "w") as handle:
    handle.write("127.0.0.1:%d\n%s\n" % (vuln_port, patched_base))
code, out, err = run_main(["--file", path, "--dry-run"])
expect("file --dry-run: 42 requests printed, nothing sent",
       code == 0 and out.count("GET /") == 42 and not requests_seen, (code, out.count("GET /")))

done = subprocess.run([sys.executable, "-I", CHECKER, "--file", path], capture_output=True, text=True)
expect("file mode from the shell: exit 0", done.returncode == 0, (done.returncode, done.stdout, done.stderr))

print("\n%d failed" % len(failures))
sys.exit(1 if failures else 0)
