"""Tunnel acceptance test with two disposable WireGuard containers.

Start the lab with short timers first, from the directory containing compose.yaml:

    ARCSYN_REFRESH_SECONDS=3 ARCSYN_CONFIG_TTL_SECONDS=12 docker compose --profile tunnel up -d --build registry
    python3 tests/tunnel.py

Needs LAB_ADMIN_PASSWORD (and LAB_ADMIN_USERNAME if not admin). Creates synthetic
devices, groups and rules, revokes a device, and briefly stops the registry to test
configuration expiry.
Changes nothing outside the containers' own network namespaces.
"""
import json, os, secrets, subprocess, time, urllib.error, urllib.request

server = os.environ.get("ARCSYN_URL", "http://127.0.0.1:8080").rstrip("/")
refresh = int(os.environ.get("ARCSYN_REFRESH_SECONDS", "3"))
ttl = int(os.environ.get("ARCSYN_CONFIG_TTL_SECONDS", "12"))
compose = ["docker", "compose", "--profile", "tunnel"]

def call(path, payload=None, token=None, method=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    data = None if payload is None else json.dumps(payload).encode()
    request = urllib.request.Request(server + "/api/" + path, data=data, headers=headers, method=method)
    with urllib.request.urlopen(request, timeout=10) as r:
        body = r.read()
        return json.loads(body) if body else None

def sh(*args, check=True):
    result = subprocess.run([*compose, *args], capture_output=True, text=True)
    if check and result.returncode:
        raise SystemExit(f"{' '.join(args)} failed:\n{result.stdout}\n{result.stderr}")
    return result

def wait(description, condition, timeout=refresh * 4 + 10):
    start = time.monotonic()
    while time.monotonic() - start < timeout:
        if condition():
            elapsed = time.monotonic() - start
            print(f"  {description}: {elapsed:.1f}s")
            return elapsed
        time.sleep(0.5)
    raise SystemExit(f"Timed out after {timeout}s waiting until {description}")

def has_interface(node):
    return sh("exec", "-T", node, "ip", "link", "show", "dev", "arcsyn0", check=False).returncode == 0

def pings(node, address):
    return sh("exec", "-T", node, "ping", "-c", "1", "-W", "1", address, check=False).returncode == 0

def connects(node, address, port):
    """Open a TCP connection over the tunnel and read the listener's greeting."""
    script = f"exec 3<>/dev/tcp/{address}/{port} && head -c 2 <&3"
    result = sh("exec", "-T", node, "timeout", "2", "bash", "-c", script, check=False)
    return result.returncode == 0 and result.stdout == "ok"

def listen(node, port):
    """A tiny TCP server in the agent container, answering "ok" to every connection."""
    server = ("use IO::Socket::INET; $s = IO::Socket::INET->new(LocalPort => shift, Listen => 5, "
              "ReuseAddr => 1) or die $!; while ($c = $s->accept) { print $c 'ok'; close $c }")
    sh("exec", "-d", "-T", node, "perl", "-e", server, str(port))

def has_rules(node):
    return sh("exec", "-T", node, "nft", "list", "table", "inet", "arcsyn_arcsyn0", check=False).returncode == 0

def running(node):
    return bool(sh("ps", "-q", "--status", "running", node).stdout.strip())

admin = call("login", {"username": os.environ.get("LAB_ADMIN_USERNAME", "admin"),
                       "password": os.environ["LAB_ADMIN_PASSWORD"].strip()})["token"]
tag = secrets.token_hex(3)
ids = {}
for node in ("node-a", "node-b"):
    issued = call("devices", {"name": f"{node}-{tag}"}, admin)
    ids[node] = issued["id"]
    sh("run", "--rm", "-T", node, "enroll", "--key", issued["enrollment_key"], "--force")
sh("up", "-d", "--force-recreate", "node-a", "node-b")

def device(node):
    return next(d for d in call("devices", token=admin) if d["id"] == ids[node])
def decide(node, state):
    call(f"devices/{ids[node]}/decisions", {"revision": device(node)["revision"], "state": state, "reason": "tunnel test"}, admin)

print("1. Pending devices get no interface")
wait("both agents checked in", lambda: all(device(n)["last_seen"] for n in ids))
time.sleep(refresh)
assert not has_interface("node-a") and not has_interface("node-b")

print("2. Approved devices in no rule get an address and a closed firewall")
decide("node-a", "approved")
decide("node-b", "approved")
address = {n: device(n)["address"] for n in ids}
for node in ids:
    for port in (8080, 9090):
        listen(node, port)
wait("both interfaces up", lambda: has_interface("node-a") and has_interface("node-b"))
assert has_rules("node-a") and has_rules("node-b")
assert not connects("node-a", address["node-b"], 8080)

print("3. A rule allows exactly what it names, in one direction")
group = {}
for name, node in (("clients", "node-a"), ("web", "node-b")):
    group[name] = call("groups", {"name": f"{name}-{tag}", "description": "tunnel test"}, admin)["id"]
    call(f"groups/{group[name]}/members", {"device": ids[node]}, admin)
call("rules", {"source_group": group["clients"], "destination_group": group["web"],
               "protocol": "tcp", "ports": "8080"}, admin)
wait("node-a reaches node-b on TCP 8080", lambda: connects("node-a", address["node-b"], 8080))
assert not connects("node-a", address["node-b"], 9090), "a port the rule does not name"
assert not pings("node-a", address["node-b"]), "ICMP without an ICMP rule"
assert not connects("node-b", address["node-a"], 8080), "the reverse direction"
icmp = call("rules", {"source_group": group["clients"], "destination_group": group["web"],
                      "protocol": "icmp"}, admin)["id"]
wait("an ICMP rule allows ping", lambda: pings("node-a", address["node-b"]))
assert not pings("node-b", address["node-a"]), "ICMP in the reverse direction"
call(f"rules/{icmp}", method="DELETE", token=admin)
wait("deleting the rule stops ping", lambda: not pings("node-a", address["node-b"]))
assert connects("node-a", address["node-b"], 8080)

print("4. Quarantine removes access on both sides")
decide("node-b", "quarantined")
cut = wait("node-a can no longer reach node-b", lambda: not connects("node-a", address["node-b"], 8080))
wait("node-b's interface and rules are removed", lambda: not has_interface("node-b") and not has_rules("node-b"))
peers = sh("exec", "-T", "node-a", "wg", "show", "arcsyn0", "peers").stdout.split()
assert peers == [], peers
decide("node-b", "approved")
wait("access returns after reapproval", lambda: connects("node-a", address["node-b"], 8080))

print("5. Revocation is final, including after a restart")
decide("node-b", "revoked")
wait("node-b's agent stops", lambda: not running("node-b"))
wait("node-a drops node-b", lambda: not connects("node-a", address["node-b"], 8080))
sh("up", "-d", "node-b")
wait("restarted node-b's agent stops again", lambda: not running("node-b"))
assert "was revoked" in sh("logs", "--tail", "5", "node-b").stdout

print("6. A configuration expires when the registry is unreachable")
sh("stop", "registry")
expired = wait("node-a removes its interface and rules",
               lambda: not has_interface("node-a") and not has_rules("node-a"), timeout=ttl + refresh * 2 + 15)
sh("start", "registry")
wait("node-a comes back after the registry returns", lambda: has_interface("node-a"), timeout=60)

print(f"PASS: tunnel acceptance with port rules. Quarantine cut access in {cut:.1f}s "
      f"(refresh {refresh}s); configuration expired {expired:.1f}s after the registry stopped (TTL {ttl}s)")
