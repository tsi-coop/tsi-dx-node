"""Mock sync responder for local testing. Listens on 8099 and answers POSTs.

  any path      {"result":"ok"}
  /echo         {"result":"ok","trace_id":...,"deadline_ms":...}: what the node told this responder (X-DX-Trace-Id,
                X-DX-Deadline-Ms). Query: sleep_ms=N waits first.
  /slow         waits sec=N seconds, then {"result":"ok"}
  /relay        a responder that is itself an application making a nested call through its own node (C9). It waits
                delay_ms (its own clock), then calls execute_sync_request on its node with the trace id it was given and
                what is left of its budget. Query: node=<node base url>&key=&secret=&contract=<uuid>&delay_ms=N.
                Always answers 200 and reports the nested call's HTTP status and body.
  /secure       a responder that authenticates the node (C10). Query: secret=<the contract's responder secret>. It
                recomputes X-DX-Signature (HMAC-SHA256 over "v1\n<contract id>\n<timestamp>\n<sha256 of body>"), refuses a
                missing or wrong signature with 401 and a timestamp more than 5 minutes off with 401, and otherwise
                answers {"result":"ok","authenticated":true,"contract_id":...}.
"""
import hashlib
import hmac
import http.server
import json
import socketserver
import time
import urllib.error
import urllib.parse
import urllib.request


class H(http.server.BaseHTTPRequestHandler):
    def _send(self, status, obj):
        b = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_POST(self):
        started = time.time()
        n = int(self.headers.get('Content-Length', 0))
        body = self.rfile.read(n)
        url = urllib.parse.urlparse(self.path)
        q = {k: v[0] for k, v in urllib.parse.parse_qs(url.query).items()}
        trace = self.headers.get('X-DX-Trace-Id')
        budget = self.headers.get('X-DX-Deadline-Ms')

        if url.path == '/secure':
            ts, sig, cid = self.headers.get('X-DX-Timestamp'), self.headers.get('X-DX-Signature'), self.headers.get('X-DX-Contract-Id')
            secret = q.get('secret', '')
            if not (ts and sig and cid and secret):
                return self._send(401, {"error": "unauthenticated"})
            try:
                fresh = abs(time.time() * 1000 - int(ts)) <= 5 * 60 * 1000
            except ValueError:
                fresh = False
            canonical = "v1\n%s\n%s\n%s" % (cid, ts, hashlib.sha256(body).hexdigest())
            expected = "v1=" + hmac.new(secret.encode(), canonical.encode(), hashlib.sha256).hexdigest()
            if not fresh or not hmac.compare_digest(expected, sig):
                return self._send(401, {"error": "bad signature or stale timestamp"})
            return self._send(200, {"result": "ok", "authenticated": True, "contract_id": cid})
        if url.path == '/echo':
            time.sleep(int(q.get('sleep_ms', '0')) / 1000.0)
            return self._send(200, {"result": "ok", "trace_id": trace, "deadline_ms": int(budget) if budget else None})
        if url.path == '/slow':
            time.sleep(float(q.get('sec', '5')))
            return self._send(200, {"result": "ok"})
        if url.path == '/relay':
            time.sleep(int(q.get('delay_ms', '0')) / 1000.0)
            # A well-behaved application keeps a margin of its own to answer in: it passes on what is left, less that margin.
            left = int(budget) - int((time.time() - started) * 1000) - 300 if budget else None
            call = {"_func": "execute_sync_request", "contract_id": q['contract'], "request_payload": json.loads(body or b'{}')}
            if trace:
                call["trace_id"] = trace
            if left is not None:
                call["deadline_ms"] = max(1, left)
            req = urllib.request.Request(q['node'] + '/api/client/dx', data=json.dumps(call).encode(), method='POST',
                                         headers={'Content-Type': 'application/json', 'X-API-Key': q['key'], 'X-API-Secret': q['secret']})
            try:
                with urllib.request.urlopen(req, timeout=(left / 1000.0 + 2) if left else 30) as r:
                    status, text = r.status, r.read().decode()
            except urllib.error.HTTPError as e:
                status, text = e.code, e.read().decode()
            except Exception as e:  # noqa
                status, text = 0, str(e)
            try:
                nested = json.loads(text)
            except ValueError:
                nested = text
            return self._send(200, {"result": "ok", "relay": {"trace_id": trace, "budget_in_ms": int(budget) if budget else None,
                                                             "budget_passed_on_ms": left, "nested_status": status, "nested": nested}})
        return self._send(200, {"result": "ok"})

    def log_message(self, *a):
        pass


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


Server(('0.0.0.0', 8099), H).serve_forever()
