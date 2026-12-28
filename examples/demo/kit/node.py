"""Calls to one node through its existing admin and client APIs."""
import json
import time
import urllib.error
import urllib.request


class DemoError(Exception):
    pass


def post(url, body, headers=None, timeout=60):
    """Returns (HTTP status, parsed body). HTTP errors are returned, not raised."""
    request = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                     headers={"Content-Type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            status, text = response.status, response.read().decode()
    except urllib.error.HTTPError as e:
        status, text = e.code, e.read().decode()
    except OSError as e:
        raise DemoError("Cannot reach %s: %s" % (url, e))
    try:
        return status, json.loads(text)
    except ValueError:
        return status, text


def message(body):
    if isinstance(body, dict):
        return str(body.get("message") or body.get("error") or body)
    return str(body)


def wait_until(check, what, seconds=60, every=1.0):
    deadline = time.time() + seconds
    while True:
        value = check()
        if value:
            return value
        if time.time() > deadline:
            raise DemoError("Timed out after %ss waiting for %s" % (seconds, what))
        time.sleep(every)


class Node:
    local = True

    def __init__(self, label, node_id, role, url, host, email, password):
        self.label, self.node_id, self.role = label, node_id, role
        self.url, self.host = url, host
        self.email, self.password = email, password
        self._token = None

    def login(self):
        status, body = post(self.url + "/api/admin/login",
                            {"_func": "admin_login", "email": self.email, "password": self.password})
        if status != 200:
            raise DemoError("Login to node %s failed (HTTP %s): %s" % (self.label, status, message(body)))
        self._token = body["token"]

    def admin(self, endpoint, func, **fields):
        status, body = self.try_admin(endpoint, func, **fields)
        if status >= 400:
            raise DemoError("%s on node %s failed (HTTP %s): %s" % (func, self.label, status, message(body)))
        return body

    def try_admin(self, endpoint, func, **fields):
        if not self._token:
            self.login()
        return post(self.url + "/api/admin/" + endpoint, {"_func": func, **fields},
                    {"Authorization": "Bearer " + self._token})

    def client(self, key, func, **fields):
        """A Client API call as the application holding key = [api_key, api_secret]."""
        return post(self.url + "/api/client/dx", {"_func": func, **fields},
                    {"X-API-Key": key[0], "X-API-Secret": key[1]})
