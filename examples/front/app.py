# A stand-in for your app (any server in any language), Python standard library only. Every path answers 200 "ok",
# so a request the proxy lets through is plain to see. /__headers answers with the names of the request headers that
# reached the app, one per line in lower case: the smoke test uses it to prove the proxy strips the routing-override
# headers (X-Original-URL and the rest) before the app, even in observe mode, where XDefend lets every request through.
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class App(BaseHTTPRequestHandler):
    def answer(self):
        body = b"ok\n"
        if self.path.split("?", 1)[0] == "/__headers":
            body = "".join(k.lower() + "\n" for k in self.headers.keys()).encode()
        self.send_response(200)
        self.send_header("content-type", "text/plain")
        self.send_header("content-length", str(len(body)))
        self.send_header("connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        self.close_connection = True

    do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = answer


ThreadingHTTPServer(("0.0.0.0", 8000), App).serve_forever()
