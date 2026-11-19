#!/usr/bin/env python3
import hashlib
import http.server
import os
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TTP_BIN = os.path.join(ROOT, "ttp_server")


def free_port(family=socket.AF_INET):
    with socket.socket(family, socket.SOCK_STREAM) as s:
        host = "::1" if family == socket.AF_INET6 else "127.0.0.1"
        s.bind((host, 0))
        return s.getsockname()[1]


def gen_cert(tmpdir, name, cn, san, ca_key=None, ca_crt=None, is_ca=False):
    key = os.path.join(tmpdir, f"{name}.key")
    crt = os.path.join(tmpdir, f"{name}.crt")
    csr = os.path.join(tmpdir, f"{name}.csr")
    ext = os.path.join(tmpdir, f"{name}.ext")
    if ca_key and ca_crt:
        subprocess.run(
            ["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", key,
             "-out", csr, "-subj", f"/CN={cn}"],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        with open(ext, "w") as f:
            f.write(f"subjectAltName={san}\n")
        subprocess.run(
            ["openssl", "x509", "-req", "-in", csr, "-CA", ca_crt, "-CAkey", ca_key,
             "-CAcreateserial", "-out", crt, "-days", "5", "-extfile", ext],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
    else:
        cmd = [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", key, "-out", crt, "-days", "5", "-subj", f"/CN={cn}",
            "-addext", f"subjectAltName={san}",
        ]
        if is_ca:
            cmd.extend([
                "-addext", "basicConstraints=critical,CA:TRUE",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            ])
        subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return crt, key


def recv_all(sock):
    chunks = []
    while True:
        data = sock.recv(4096)
        if not data:
            break
        chunks.append(data)
    return b"".join(chunks)


def wait_port(host, port, family=socket.AF_INET, timeout=5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.socket(family, socket.SOCK_STREAM) as s:
                s.settimeout(0.2)
                s.connect((host, port))
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"Timeout waiting for {host}:{port}")


class ConcurrentHTTPServer(http.server.ThreadingHTTPServer):
    request_queue_size = 128
    allow_reuse_address = True


class TestHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        if self.path == "/hello":
            body = b"hello from backend"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/100mb":
            total = 100 * 1024 * 1024
            chunk = b"A" * 65536
            self.send_response(200)
            self.send_header("Content-Length", str(total))
            self.end_headers()
            sent = 0
            while sent < total:
                to_send = min(len(chunk), total - sent)
                self.wfile.write(chunk[:to_send])
                sent += to_send
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        data = self.rfile.read(length)
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def start_ttp(cfg_path):
    proc = subprocess.Popen(
        [TTP_BIN, "-c", cfg_path],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    return proc


def stop_ttp(proc):
    if proc.poll() is None:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    return proc.returncode, proc.stderr.read()


def run_half_close_backend(port, stop_event):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(4)
    srv.settimeout(0.2)
    while not stop_event.is_set():
        try:
            conn, _ = srv.accept()
        except socket.timeout:
            continue
        with conn:
            chunks = []
            while True:
                data = conn.recv(4096)
                if not data:
                    break
                chunks.append(data)
            # Client sent half-close; now send delayed response
            time.sleep(0.05)
            conn.sendall(b"ACK:" + b"".join(chunks))
    srv.close()


def test_core_proxy_and_100mb(tmpdir):
    print("[1/5] Testing HTTP proxy, curl, 100MB download, and half-close...")
    crt, key = gen_cert(tmpdir, "srv", "localhost", "DNS:localhost,IP:127.0.0.1")

    backend_port = free_port()
    httpd = ConcurrentHTTPServer(("127.0.0.1", backend_port), TestHandler)
    t_http = threading.Thread(target=httpd.serve_forever, daemon=True)
    t_http.start()

    proxy_port = free_port()
    cfg_path = os.path.join(tmpdir, "proxy.conf")
    with open(cfg_path, "w") as f:
        f.write(
            f"listen_host = 127.0.0.1\n"
            f"listen_port = {proxy_port}\n"
            f"upstream_host = 127.0.0.1\n"
            f"upstream_port = {backend_port}\n"
            f"cert_file = {crt}\n"
            f"key_file = {key}\n"
            f"alpn = http/1.1\n"
            f"rate_limit_max = 100\n"
            f"max_connections = 64\n"
        )

    proc = start_ttp(cfg_path)
    try:
        wait_port("127.0.0.1", proxy_port)

        # curl GET
        res = subprocess.run(
            ["curl", "-fsS", "--cacert", crt, "--resolve",
             f"localhost:{proxy_port}:127.0.0.1",
             f"https://localhost:{proxy_port}/hello"],
            check=True, capture_output=True,
        )
        assert res.stdout == b"hello from backend", f"Unexpected curl GET: {res.stdout}"

        # curl 100MB download
        res100 = subprocess.run(
            ["curl", "-fsS", "--cacert", crt, "--resolve",
             f"localhost:{proxy_port}:127.0.0.1",
             f"https://localhost:{proxy_port}/100mb"],
            check=True, capture_output=True,
        )
        assert len(res100.stdout) == 100 * 1024 * 1024, f"Expected 100MB, got {len(res100.stdout)}"
        expected_hash = hashlib.sha256(b"A" * (100 * 1024 * 1024)).hexdigest()
        actual_hash = hashlib.sha256(res100.stdout).hexdigest()
        assert actual_hash == expected_hash

        # openssl s_client check
        s_res = subprocess.run(
            ["openssl", "s_client", "-connect", f"127.0.0.1:{proxy_port}",
             "-CAfile", crt, "-alpn", "http/1.1"],
            input=b"GET /hello HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            capture_output=True, timeout=5,
        )
        assert b"ALPN protocol: http/1.1" in s_res.stdout or b"ALPN protocol: http/1.1" in s_res.stderr
    finally:
        rc, err = stop_ttp(proc)
        httpd.shutdown()
        httpd.server_close()
        assert rc == 0, f"TTP exited with {rc}: {err}"

    # Half-close test against raw TCP backend
    hc_port = free_port()
    stop_ev = threading.Event()
    t_hc = threading.Thread(target=run_half_close_backend, args=(hc_port, stop_ev), daemon=True)
    t_hc.start()

    proxy_hc_port = free_port()
    cfg_hc = os.path.join(tmpdir, "hc.conf")
    with open(cfg_hc, "w") as f:
        f.write(
            f"listen_host = 127.0.0.1\n"
            f"listen_port = {proxy_hc_port}\n"
            f"upstream_host = 127.0.0.1\n"
            f"upstream_port = {hc_port}\n"
            f"cert_file = {crt}\n"
            f"key_file = {key}\n"
        )
    hc_bin = os.path.join(tmpdir, "test_half_close")
    subprocess.run(
        ["gcc", "-std=c11", "-O2", "-o", hc_bin,
         os.path.join(ROOT, "tests", "test_half_close.c"), "-lssl", "-lcrypto"],
        check=True,
    )
    proc_hc = start_ttp(cfg_hc)
    try:
        wait_port("127.0.0.1", proxy_hc_port)
        hc_res = subprocess.run(
            [hc_bin, str(proxy_hc_port), crt, "half-close-payload"],
            check=True, capture_output=True, timeout=5,
        )
        assert hc_res.stdout == b"ACK:half-close-payload", f"Half-close failed: {hc_res.stdout!r}"
    finally:
        stop_ttp(proc_hc)
        stop_ev.set()
        t_hc.join(timeout=2)


def test_ipv6_and_limits(tmpdir):
    print("[2/5] Testing IPv6, handshake timeout, and pre-handshake rate limit...")
    crt, key = gen_cert(tmpdir, "v6", "localhost", "DNS:localhost,IP:::1,IP:127.0.0.1")

    backend_port = free_port()
    httpd = ConcurrentHTTPServer(("127.0.0.1", backend_port), TestHandler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    v6_port = free_port(socket.AF_INET6)
    cfg_path = os.path.join(tmpdir, "v6.conf")
    with open(cfg_path, "w") as f:
        f.write(
            f"listen_host = ::1\n"
            f"listen_port = {v6_port}\n"
            f"upstream_host = 127.0.0.1\n"
            f"upstream_port = {backend_port}\n"
            f"cert_file = {crt}\n"
            f"key_file = {key}\n"
            f"handshake_timeout_ms = 500\n"
            f"rate_limit_max = 4\n"
            f"rate_limit_window_sec = 60\n"
        )
    proc = start_ttp(cfg_path)
    try:
        wait_port("::1", v6_port, family=socket.AF_INET6)

        # 1. Slowloris handshake timeout test (1st connection)
        slow = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        slow.settimeout(3)
        slow.connect(("::1", v6_port))
        time.sleep(0.8)
        assert slow.recv(1024) == b"", "Expected stalled handshake to be closed after timeout"
        slow.close()

        # 2. Valid IPv6 TLS request (2nd & 3rd connections)
        ctx = ssl.create_default_context(cafile=crt)
        for _ in range(2):
            with socket.create_connection(("::1", v6_port), timeout=3) as raw:
                with ctx.wrap_socket(raw, server_hostname="localhost") as ssock:
                    ssock.sendall(b"GET /hello HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    resp = recv_all(ssock)
                    assert b"hello from backend" in resp

        # 3. 4th connection must be rate-limited before TLS handshake
        blocked = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        blocked.settimeout(2)
        blocked.connect(("::1", v6_port))
        assert blocked.recv(1024) == b"", "Expected 4th connection to be rate-limited"
        blocked.close()
    finally:
        rc, err = stop_ttp(proc)
        httpd.shutdown()
        httpd.server_close()
        assert rc == 0, f"TTP exited with {rc}: {err}"


def test_sni_mtls_and_sighup_reload(tmpdir):
    print("[3/5] Testing SNI, mTLS, and SIGHUP certificate reload...")
    ca_crt, ca_key = gen_cert(tmpdir, "ca", "TTP Test CA", "DNS:ca.local", is_ca=True)
    def_crt, def_key = gen_cert(tmpdir, "def", "default.local", "DNS:default.local", ca_key, ca_crt)
    alt_crt, alt_key = gen_cert(tmpdir, "alt", "alt.local", "DNS:alt.local", ca_key, ca_crt)
    new_crt, new_key = gen_cert(tmpdir, "new", "reloaded.local", "DNS:localhost,DNS:reloaded.local", ca_key, ca_crt)
    cli_crt, cli_key = gen_cert(tmpdir, "cli", "client.local", "DNS:client.local", ca_key, ca_crt)

    backend_port = free_port()
    httpd = ConcurrentHTTPServer(("127.0.0.1", backend_port), TestHandler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    proxy_port = free_port()
    cfg_path = os.path.join(tmpdir, "sni_mtls.conf")
    with open(cfg_path, "w") as f:
        f.write(
            f"listen_host = 127.0.0.1\n"
            f"listen_port = {proxy_port}\n"
            f"upstream_host = 127.0.0.1\n"
            f"upstream_port = {backend_port}\n"
            f"cert_file = {def_crt}\n"
            f"key_file = {def_key}\n"
            f"ca_file = {ca_crt}\n"
            f"require_client_cert = true\n"
            f"sni = alt.local,{alt_crt},{alt_key}\n"
            f"rate_limit_max = 100\n"
        )

    proc = start_ttp(cfg_path)
    try:
        wait_port("127.0.0.1", proxy_port)

        # Without client cert -> must fail
        ctx_no_cert = ssl.create_default_context(cafile=ca_crt)
        try:
            with socket.create_connection(("127.0.0.1", proxy_port), timeout=3) as raw:
                with ctx_no_cert.wrap_socket(raw, server_hostname="default.local") as ssock:
                    ssock.sendall(b"GET /hello HTTP/1.1\r\nHost: default.local\r\n\r\n")
                    data = ssock.recv(1024)
                    assert data == b"", "Expected mTLS handshake failure without client cert"
        except ssl.SSLError:
            pass

        # With client cert + SNI alt.local -> must succeed and present alt.local cert
        ctx_mtls = ssl.create_default_context(cafile=ca_crt)
        ctx_mtls.load_cert_chain(certfile=cli_crt, keyfile=cli_key)
        with socket.create_connection(("127.0.0.1", proxy_port), timeout=3) as raw:
            with ctx_mtls.wrap_socket(raw, server_hostname="alt.local") as ssock:
                peer = ssock.getpeercert()
                cn = dict(x[0] for x in peer["subject"])["commonName"]
                assert cn == "alt.local", f"Expected SNI cert alt.local, got {cn}"

                # Keep this connection open across SIGHUP reload!
                shutil.copyfile(new_crt, def_crt)
                shutil.copyfile(new_key, def_key)
                proc.send_signal(signal.SIGHUP)
                time.sleep(0.2)

                # Existing connection still works
                ssock.sendall(b"GET /hello HTTP/1.1\r\nHost: alt.local\r\nConnection: close\r\n\r\n")
                assert b"hello from backend" in recv_all(ssock)

        # New connection to default cert gets reloaded.local
        with socket.create_connection(("127.0.0.1", proxy_port), timeout=3) as raw:
            with ctx_mtls.wrap_socket(raw, server_hostname="reloaded.local") as ssock:
                peer = ssock.getpeercert()
                cn = dict(x[0] for x in peer["subject"])["commonName"]
                assert cn == "reloaded.local", f"Expected reloaded.local, got {cn}"
    finally:
        rc, err = stop_ttp(proc)
        httpd.shutdown()
        httpd.server_close()
        assert rc == 0, f"TTP exited with {rc}: {err}"


def test_bandwidth_limit(tmpdir):
    print("[4/5] Testing bandwidth token bucket...")
    crt, key = gen_cert(tmpdir, "bw", "localhost", "DNS:localhost,IP:127.0.0.1")
    backend_port = free_port()
    httpd = ConcurrentHTTPServer(("127.0.0.1", backend_port), TestHandler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    proxy_port = free_port()
    cfg_path = os.path.join(tmpdir, "bw.conf")
    # 512 KB/s limit -> 1MB+ or 2MB would take >1s; let's test 256 KB/s on POST echo of 512 KB
    with open(cfg_path, "w") as f:
        f.write(
            f"listen_host = 127.0.0.1\n"
            f"listen_port = {proxy_port}\n"
            f"upstream_host = 127.0.0.1\n"
            f"upstream_port = {backend_port}\n"
            f"cert_file = {crt}\n"
            f"key_file = {key}\n"
            f"bandwidth_bps = 262144\n"
        )
    proc = start_ttp(cfg_path)
    try:
        wait_port("127.0.0.1", proxy_port)
        payload = b"X" * (600 * 1024)
        t0 = time.monotonic()
        res = subprocess.run(
            ["curl", "-fsS", "--cacert", crt, "--resolve",
             f"localhost:{proxy_port}:127.0.0.1",
             "--data-binary", "@-", f"https://localhost:{proxy_port}/echo"],
            input=payload, check=True, capture_output=True,
        )
        elapsed = time.monotonic() - t0
        assert len(res.stdout) == len(payload)
        assert elapsed >= 0.8, f"Expected bandwidth throttling >= 0.8s, took {elapsed:.2f}s"
    finally:
        rc, err = stop_ttp(proc)
        httpd.shutdown()
        httpd.server_close()
        assert rc == 0, f"TTP exited with {rc}: {err}"


def test_concurrency_benchmark(tmpdir):
    print("[5/5] Testing concurrent connections (50 parallel TLS requests)...")
    crt, key = gen_cert(tmpdir, "conc", "localhost", "DNS:localhost,IP:127.0.0.1")
    backend_port = free_port()
    httpd = ConcurrentHTTPServer(("127.0.0.1", backend_port), TestHandler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    proxy_port = free_port()
    cfg_path = os.path.join(tmpdir, "conc.conf")
    with open(cfg_path, "w") as f:
        f.write(
            f"listen_host = 127.0.0.1\n"
            f"listen_port = {proxy_port}\n"
            f"upstream_host = 127.0.0.1\n"
            f"upstream_port = {backend_port}\n"
            f"cert_file = {crt}\n"
            f"key_file = {key}\n"
            f"workers = 2\n"
            f"rate_limit_max = 1000\n"
            f"max_connections = 256\n"
        )
    proc = start_ttp(cfg_path)
    try:
        wait_port("127.0.0.1", proxy_port)
        ctx = ssl.create_default_context(cafile=crt)
        errors = []

        def worker():
            try:
                with socket.create_connection(("127.0.0.1", proxy_port), timeout=5) as raw:
                    with ctx.wrap_socket(raw, server_hostname="localhost") as ssock:
                        ssock.sendall(b"GET /hello HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                        resp = recv_all(ssock)
                        if b"hello from backend" not in resp:
                            errors.append(f"Bad response: {resp}")
            except Exception as exc:
                errors.append(str(exc))

        t0 = time.monotonic()
        threads = [threading.Thread(target=worker) for _ in range(50)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        elapsed = time.monotonic() - t0
        assert not errors, f"Concurrency errors: {errors[:5]}"
        print(f"    50 concurrent TLS-proxied HTTP requests completed in {elapsed:.3f}s")
    finally:
        rc, err = stop_ttp(proc)
        httpd.shutdown()
        httpd.server_close()
        assert rc == 0, f"TTP exited with {rc}: {err}"


def main():
    with tempfile.TemporaryDirectory() as tmpdir:
        test_core_proxy_and_100mb(tmpdir)
        test_ipv6_and_limits(tmpdir)
        test_sni_mtls_and_sighup_reload(tmpdir)
        test_bandwidth_limit(tmpdir)
        test_concurrency_benchmark(tmpdir)
    print("All integration tests passed!")


if __name__ == "__main__":
    main()
