"""Create throwaway, local-only Compose credentials in .env.

Never changes a value that is already there. Adds any setting a newer version needs.
"""
from pathlib import Path
import base64, getpass, os, secrets, subprocess, sys

path = Path(__file__).resolve().parent / ".env"
settings = {
    "LAB_ADMIN_USERNAME": lambda: "admin",
    "LAB_ADMIN_PASSWORD": lambda: secrets.token_urlsafe(18),
    "PG_SECRET": lambda: secrets.token_hex(32),
    "ANALYTICS_SECRET": lambda: secrets.token_hex(32),
}

def read_env():
    return dict(line.split("=", 1) for line in path.read_text().splitlines() if "=" in line)

if path.exists():
    missing = [name for name in settings if name not in read_env()]
    if missing:
        text = path.read_text()
        with open(path, "a", newline="\n") as out:
            if text and not text.endswith("\n"):
                out.write("\n")
            for name in missing:
                out.write(f"{name}={settings[name]()}\n")
        print("Added to .env:", ", ".join(missing), "(existing values unchanged).")
    else:
        print(".env already has every setting and was left unchanged.")
else:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        # newline="\n" keeps the file free of carriage returns on Windows.
        with os.fdopen(fd, "w", newline="\n") as out:
            if os.name == "nt":
                # The POSIX mode above is ignored on Windows: limit the ACL to the current user.
                subprocess.run(["icacls", str(path), "/inheritance:r", "/grant:r",
                                f"{getpass.getuser()}:F"], check=True, stdout=subprocess.DEVNULL)
            for name, make in settings.items():
                out.write(f"{name}={make()}\n")
    except BaseException:
        path.unlink(missing_ok=True)
        raise
    print("Local credentials written to .env.")

env = read_env()
print(f"Sign in as {env['LAB_ADMIN_USERNAME']!r} with the LAB_ADMIN_PASSWORD value from .env.")
print("The password only creates the first administrator. Change accounts in the Users page afterwards.")
print("Synthetic test public key (no associated private key):", base64.b64encode(secrets.token_bytes(32)).decode())
