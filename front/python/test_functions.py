"""Tests for the Python function wrappers: xdefend_gcp (through the real Functions Framework: functions_framework.create_app
and its Flask test client) and xdefend_azure (with azure-functions' own HttpRequest / HttpResponse, the types the Azure
Functions Python worker hands over). Run from the repository root:
    pip install functions-framework azure-functions
    PYTHONPATH=python:front/python python -m unittest discover -s front/python -p 'test_*.py' -v
No network: the Functions Framework's app is driven in process."""
import asyncio
import json
import os
import sys
import tempfile
import textwrap
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "..", "..", "python")]

try:
    import functions_framework  # noqa: F401
    HAVE_FF = True
except ImportError:
    HAVE_FF = False
try:
    import azure.functions as func
    HAVE_AZ = True
except ImportError:
    HAVE_AZ = False

SQLI = "/item?id=1+UNION+SELECT+null%2Cnull"
SSRF = '{"url": "http://169.254.169.254/latest/meta-data/"}'
MAIN = textwrap.dedent('''
    import json
    import os
    import functions_framework
    from xdefend_gcp import with_xdefend


    def ran(path):  # what reached a function, one path per line (the test reads it)
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "ran.txt"), "a") as f:
            f.write(path + "\\n")

    @functions_framework.http
    @with_xdefend(mode="block")
    def hello(request):
        ran(request.path)
        return json.dumps({"path": request.path, "body": request.get_data(as_text=True),
                           "xff": request.headers.get("X-Forwarded-For"), "xfh": request.headers.get("X-Forwarded-Host"),
                           "proto": request.headers.get("X-Forwarded-Proto")})

    @functions_framework.http
    @with_xdefend(mode="observe")
    def watch(request):
        ran(request.path)
        return "ran"
''')


class Refusals(unittest.TestCase):
    """no platform package needed: the wrappers never see the response, so a response tripwire passed in code is refused"""

    def test_tripwire_refused(self):
        from _xdefend_front import build_guard
        for name in ("response_tripwire", "responseTripwire"):
            with self.assertRaisesRegex(ValueError, "tripwire"):
                build_guard(None, "observe", {}, {name: {"markers": ["canary-marker-0001"]}})
        self.assertIsNotNone(build_guard(None, "observe", {}, {"response_tripwire": None}))


@unittest.skipUnless(HAVE_FF, "pip install functions-framework")
class GcpFunctionsFramework(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        cls.src = os.path.join(cls.dir, "main.py")
        with open(cls.src, "w") as f:
            f.write(MAIN)

    def test_pass_block_body_and_ip(self):
        from functions_framework import create_app
        open(os.path.join(self.dir, "ran.txt"), "w").close()  # only this test's requests
        c = create_app(target="hello", source=self.src, signature_type="http").test_client()
        r = c.get("/hello", headers={"X-Forwarded-For": "198.51.100.7, 203.0.113.9", "X-Forwarded-Host": "evil.example", "X-Forwarded-Proto": "https"})
        self.assertEqual(r.status_code, 200)
        got = json.loads(r.get_data(as_text=True))
        self.assertEqual(got["xff"], "203.0.113.9", "the right-most entry (Google's front end appends the caller)")
        self.assertIsNone(got["xfh"], "client forwarding headers removed")
        self.assertEqual(got["proto"], "https", "X-Forwarded-Proto kept")
        # the body the guard read is put back: the function reads every byte
        body = json.dumps({"name": "x" * 70000})
        r = c.post("/hello", data=body, content_type="application/json")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(json.loads(r.get_data(as_text=True))["body"], body)
        for path in ("/.env", SQLI):
            r = c.get(path)
            self.assertEqual(r.status_code, 403, path)
        r = c.post("/hello", data=SSRF, content_type="application/json")
        self.assertEqual(r.status_code, 403, "a cloud-metadata URL in a JSON body (the body is read)")
        with open(os.path.join(self.dir, "ran.txt")) as f:
            ran = f.read().split()
        self.assertIn("/hello", ran)
        self.assertNotIn("/.env", ran)
        self.assertNotIn("/item", ran)

    def test_observe_runs_the_function(self):
        from functions_framework import create_app
        c = create_app(target="watch", source=self.src, signature_type="http").test_client()
        r = c.get("/.env")
        self.assertEqual((r.status_code, r.get_data(as_text=True)), (200, "ran"))


def az_req(method="GET", path="/api/hello", query="", body=b"", headers=None):
    url = "https://app.azurewebsites.net" + path + ("?" + query if query else "")
    return func.HttpRequest(method=method, url=url, headers=headers or {}, params={}, route_params={}, body=body)


@unittest.skipUnless(HAVE_AZ, "pip install azure-functions")
class AzureFunctions(unittest.TestCase):
    def setUp(self):
        from xdefend_azure import with_xdefend
        self.seen = []

        @with_xdefend(mode="block")
        def hello(req, context=None):
            self.seen.append(req)
            return func.HttpResponse("hello " + req.get_body().decode())

        @with_xdefend(mode="block")
        async def hello_async(req):
            self.seen.append(req)
            return func.HttpResponse("async")

        self.hello, self.hello_async = hello, hello_async

    def test_pass_keeps_body_and_sets_ip(self):
        r = self.hello(az_req("POST", body=b'{"a":1}', headers={"content-type": "application/json", "x-forwarded-for": "198.51.100.7, 203.0.113.9:51234",
                                                               "x-forwarded-host": "evil.example", "x-forwarded-proto": "https"}))
        self.assertEqual((r.status_code, r.get_body()), (200, b'hello {"a":1}'))
        req = self.seen[-1]
        self.assertEqual(req.headers.get("x-forwarded-for"), "203.0.113.9", "right-most entry, port dropped")
        self.assertIsNone(req.headers.get("x-forwarded-host"))
        self.assertEqual(req.headers.get("x-forwarded-proto"), "https")

    def test_block_by_keyword_and_positional_and_async(self):
        r = self.hello(req=az_req(path="/api/.env"), context=object())  # the worker passes bindings by name
        self.assertIsInstance(r, func.HttpResponse)
        self.assertEqual(r.status_code, 403)
        r = self.hello(az_req(path="/api/item", query="id=1+UNION+SELECT+null%2Cnull"))
        self.assertEqual(r.status_code, 403)
        r = asyncio.run(self.hello_async(az_req(path="/api/.env")))
        self.assertEqual(r.status_code, 403)
        r = self.hello(az_req("POST", body=SSRF.encode(), headers={"content-type": "application/json"}))
        self.assertEqual(r.status_code, 403, "a cloud-metadata URL in a JSON body (the body is read)")
        self.assertEqual(self.seen, [], "the function never ran for a blocked request")
        self.assertEqual(asyncio.run(self.hello_async(az_req())).get_body(), b"async")

    def test_signature_kept_for_the_worker(self):
        import inspect
        self.assertEqual(list(inspect.signature(self.hello).parameters), ["req", "context"])

    def test_azure_ip(self):
        from xdefend_azure import azure_ip
        self.assertEqual(azure_ip("1.2.3.4:80, 203.0.113.9:443"), "203.0.113.9")
        self.assertEqual(azure_ip("[2001:db8::1]:443"), "2001:db8::1")
        self.assertEqual(azure_ip("2001:db8::2"), "2001:db8::2")
        self.assertIsNone(azure_ip(""))


if __name__ == "__main__":
    unittest.main()
