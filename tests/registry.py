"""Run against a disposable local lab. Leaves synthetic devices and one disabled test user."""
import base64, json, os, secrets, urllib.error, urllib.request
from concurrent.futures import ThreadPoolExecutor

base = os.environ.get("ARCSYN_URL", "http://127.0.0.1:8080").rstrip("/") + "/"
url = base + "api/"
admin_name = os.environ.get("LAB_ADMIN_USERNAME", "admin").strip()
admin_password = os.environ["LAB_ADMIN_PASSWORD"].strip()

def call(path, payload=None, token=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    request = urllib.request.Request(url+path, headers=headers,
        data=None if payload is None else json.dumps(payload).encode())
    try:
        with urllib.request.urlopen(request, timeout=10) as r:
            body = r.read()
            return r.status, json.loads(body) if body else None
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()

def login(username, password):
    status, body = call("login", {"username": username, "password": password})
    assert status == 200, (status, body)
    return body["token"]

def new_key():
    return base64.b64encode(secrets.token_bytes(32)).decode()

tag = secrets.token_hex(3)

# Sessions, throttling and headers
assert call("devices")[0] == 401
assert call("devices", token="not-a-session")[0] == 401
assert call("nope")[0] == 404
assert call("login", {"username": admin_name, "password": "wrong password!"})[0] == 401
ghost = {"username": "ghost-"+tag, "password": "x"*12}
assert [call("login", ghost)[0] for _ in range(6)] == [401]*5 + [429]
admin = login(admin_name, admin_password)
assert call("me", token=admin) == (200, {"username": admin_name, "role": "admin"})
with urllib.request.urlopen(base, timeout=5) as r:
    assert "frame-ancestors 'none'" in r.headers["Content-Security-Policy"]
    assert r.headers["X-Content-Type-Options"] == "nosniff"

# Manual registration with a known public key
device = {"name": "qa-"+tag, "public_key": new_key()}
assert call("devices", {**device, "public_key": "abc"}, admin)[0] == 400
assert call("devices", {**device, "state": "approved"}, admin)[0] == 422
status, row = call("devices", device, admin)
assert status == 201 and row["state"] == "pending" and "enrollment_key" not in row, row
assert call("devices", device, admin)[0] == 409
assert call("devices", {**device, "name": device["name"]+"-copy"}, admin)[0] == 409
padded = new_key()
status, copy = call("devices", {"name": device["name"]+"-pad", "public_key": padded+"\n"}, admin)
assert status == 201 and copy["public_key"] == padded, (status, copy)

# Decisions, concurrency and audit
path = "devices/"+row["id"]+"/decisions"
def set_state(rev, state, reason="lab test"):
    return call(path, {"state": state, "revision": rev, "reason": reason}, admin)[0]
assert set_state(1, "approved", " ") == 400
assert set_state(1, "quarantined") == 409
with ThreadPoolExecutor(2) as pool:
    results = list(pool.map(lambda _: set_state(1, "approved"), range(2)))
assert sorted(results) == [200, 409], results
assert set_state(1, "revoked") == 409
assert set_state(2, "quarantined") == 200
assert set_state(3, "approved") == 200
assert set_state(4, "revoked") == 200
assert set_state(5, "approved") == 409
events = [e for e in call("audit", token=admin)[1] if e.get("device_id") == row["id"]]
assert [e["revision"] for e in events] == [5, 4, 3, 2, 1]
assert all(e["actor"] == admin_name for e in events)
# Sign-ins are audited for existing accounts only; unknown usernames are not logged.
actions = {(e["action"], e["subject"]) for e in call("audit", token=admin)[1] if e["kind"] == "admin"}
assert {("sign_in.failed", admin_name), ("sign_in.succeeded", admin_name)} <= actions, actions
assert not any(subject == ghost["username"] for _, subject in actions)

# Enrollment keys: issued when no public key is given, single use, replaceable
status, issued = call("devices", {"name": "ek-"+tag}, admin)
assert status == 201 and issued["state"] == "enrolling" and issued["public_key"] is None, issued
first_key = issued["enrollment_key"]
status, reissued = call(f"devices/{issued['id']}/enrollment-key", {}, admin)
assert status == 200 and reissued["revision"] == 2, reissued
assert call("enroll", {"enrollment_key": first_key, "public_key": new_key()})[0] == 401
enrolled_key = new_key()
status, enrolled = call("enroll", {"enrollment_key": reissued["enrollment_key"], "public_key": enrolled_key})
assert status == 201 and enrolled["state"] == "pending" and enrolled["public_key"] == enrolled_key, enrolled
assert call("enroll", {"enrollment_key": reissued["enrollment_key"], "public_key": new_key()})[0] == 401
assert call(f"devices/{issued['id']}/enrollment-key", {}, admin)[0] == 409
status, cancelled = call("devices", {"name": "ek-cancel-"+tag}, admin)
assert call(f"devices/{cancelled['id']}/decisions",
            {"revision": 1, "state": "revoked", "reason": "cancelled"}, admin)[0] == 200
assert call("enroll", {"enrollment_key": cancelled["enrollment_key"], "public_key": new_key()})[0] == 401

# User accounts: a user role enrolls from the agent but cannot administer
member = {"username": "qa-user-"+tag, "password": secrets.token_urlsafe(16), "role": "user"}
status, account = call("users", member, admin)
assert status == 201 and account["role"] == "user", account
assert call("users", member, admin)[0] == 409
assert call("users", {**member, "username": "x"}, admin)[0] == 400
assert call("users", {**member, "username": "qa-short-"+tag, "password": "short"}, admin)[0] == 400
user = login(member["username"], member["password"])
assert call("devices", token=user)[0] == 403
assert call("users", token=user)[0] == 403
assert call("enroll", {"name": "anon-"+tag, "public_key": new_key()})[0] == 401
status, mine = call("enroll", {"name": "agent-"+tag, "public_key": new_key()}, user)
assert status == 201 and mine["state"] == "pending" and mine["owner"] == member["username"], mine
assert [d["id"] for d in call("me/devices", token=user)[1]] == [mine["id"]]
assert any(d["id"] == mine["id"] and d["owner"] == member["username"] for d in call("devices", token=admin)[1])

# Disabling an account ends its sessions; an admin cannot disable themselves
assert call(f"users/{account['id']}", {"disabled": True}, admin)[0] == 200
assert call("me", token=user)[0] == 401
assert call("login", {"username": member["username"], "password": member["password"]})[0] == 401
admin_id = next(u["id"] for u in call("users", token=admin)[1] if u["username"] == admin_name)
assert call(f"users/{admin_id}", {"disabled": True}, admin)[0] == 409

# Signing out ends the session
assert call("logout", {}, admin)[0] == 204
assert call("me", token=admin)[0] == 401
print("PASS: sessions, roles, throttling, headers, validation, uniqueness, concurrency, "
      "transitions, audit (devices and sign-ins), enrollment keys and agent enrollment")
