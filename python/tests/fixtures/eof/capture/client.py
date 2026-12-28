"""send the capture requests: raw HTTP/1.1 over a socket (exact framing), and h2c prior knowledge with the h2 library."""
import socket
import sys
import time

H1 = [
    ("h1-get-nobody", b"GET /pay HTTP/1.1\r\nHost: x\r\nX-Cap-Case: h1-get-nobody\r\nConnection: close\r\n\r\n"),
    ("h1-post-ct-nolength", b"POST /pay HTTP/1.1\r\nHost: x\r\nX-Cap-Case: h1-post-ct-nolength\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n"),
    ("h1-post-cl", b"POST /pay HTTP/1.1\r\nHost: x\r\nX-Cap-Case: h1-post-cl\r\nContent-Type: application/json\r\nContent-Length: 15\r\nConnection: close\r\n\r\n{\"amount\":-500}"),
    ("h1-post-chunked", b"POST /pay HTTP/1.1\r\nHost: x\r\nX-Cap-Case: h1-post-chunked\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\nf\r\n{\"amount\":-500}\r\n0\r\n\r\n"),
    ("h1-post-cl0", b"POST /pay HTTP/1.1\r\nHost: x\r\nX-Cap-Case: h1-post-cl0\r\nContent-Type: application/json\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
    ("h10-post-ct-nolength", b"POST /pay HTTP/1.0\r\nHost: x\r\nX-Cap-Case: h10-post-ct-nolength\r\nContent-Type: application/json\r\n\r\n"),
    # adversarial: no length header, yet body bytes after the blank line (RFC 9112 6.3: a request has no body here, so the
    # server must hand the app 0 bytes, never read to close)
    ("h1-post-ct-nolength-trailing-bytes", b"POST /pay HTTP/1.1\r\nHost: x\r\nX-Cap-Case: h1-post-ct-nolength-trailing-bytes\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{\"amount\":-500}"),
    ("h10-post-ct-nolength-trailing-bytes", b"POST /pay HTTP/1.0\r\nHost: x\r\nX-Cap-Case: h10-post-ct-nolength-trailing-bytes\r\nContent-Type: application/json\r\n\r\n{\"amount\":-500}"),
]


def h1(port, prefix):
    for case, raw in H1:
        s = socket.create_connection(("127.0.0.1", port), timeout=5)
        s.sendall(raw.replace(b"X-Cap-Case: " + case.encode(), b"X-Cap-Case: " + (prefix + case).encode()))
        out = b""
        try:
            while True:
                c = s.recv(65536)
                if not c:
                    break
                out += c
        except socket.timeout:
            pass
        s.close()
        print(prefix + case, out.split(b"\r\n", 1)[0])


def h2(port, prefix):
    import h2.config
    import h2.connection
    import h2.events
    cases = [
        ("h2-post-ct-endstream", [(":method", "POST"), ("content-type", "application/json")], None),
        ("h2-post-ct-data-nolength", [(":method", "POST"), ("content-type", "application/json")], b'{"amount":-500}'),
        ("h2-post-nothing-data", [(":method", "POST")], b'{"amount":-500}'),
        ("h2-post-cl", [(":method", "POST"), ("content-type", "application/json"), ("content-length", "15")], b'{"amount":-500}'),
        ("h2-get-nobody", [(":method", "GET")], None),
    ]
    for case, hs, data in cases:
        s = socket.create_connection(("127.0.0.1", port), timeout=5)
        c = h2.connection.H2Connection(h2.config.H2Configuration(client_side=True))
        c.initiate_connection()
        s.sendall(c.data_to_send())
        headers = [hs[0], (":path", "/pay"), (":scheme", "http"), (":authority", "x")] + hs[1:] + [("x-cap-case", prefix + case)]
        sid = c.get_next_available_stream_id()
        c.send_headers(sid, headers, end_stream=data is None)
        if data is not None:
            c.send_data(sid, data, end_stream=True)
        s.sendall(c.data_to_send())
        status, done = None, False
        while not done:
            b = s.recv(65536)
            if not b:
                break
            for ev in c.receive_data(b):
                if isinstance(ev, h2.events.ResponseReceived):
                    status = dict(ev.headers).get(b":status")
                if isinstance(ev, (h2.events.StreamEnded, h2.events.StreamReset)):
                    done = True
            s.sendall(c.data_to_send())
        s.close()
        print(prefix + case, status)


if __name__ == "__main__":
    port, prefix, which = int(sys.argv[1]), sys.argv[2], sys.argv[3]
    if "1" in which:
        h1(port, prefix)
    if "2" in which:
        h2(port, prefix)
