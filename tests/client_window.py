"""
One visible demo client for the Secure File Transfer System.

Run through launch_50_terminals.py; do not use real account passwords.
Each worker logs in with a dedicated demo account, performs LIST, stays
connected for a short observation window, then logs out.
"""
import argparse
import os
import sys
import time

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from client import SecureFTClient, ClientError


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--id", type=int, required=True)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5000)
    parser.add_argument("--no-tls", action="store_true")
    parser.add_argument("--cafile", default="certs/server.crt")
    parser.add_argument("--hold-seconds", type=int, default=35)
    args = parser.parse_args()

    username = "demo_client_%02d" % args.id
    password = os.environ.get("SFT_DEMO_PASSWORD")
    if not password:
        print("[CONFIG ERROR] SFT_DEMO_PASSWORD environment variable is missing.")
        return 2

    client = SecureFTClient(
        host=args.host,
        port=args.port,
        use_tls=not args.no_tls,
        cafile=args.cafile,
        timeout=45,
    )

    print("=" * 54, flush=True)
    print(" SECURE FILE TRANSFER - CLIENT %02d" % args.id, flush=True)
    print("=" * 54, flush=True)
    print("[TARGET] %s:%d" % (args.host, args.port), flush=True)
    print("[USER]   %s" % username, flush=True)
    print("[STATE]  Connecting...", flush=True)

    logged_in = False
    exit_code = 0
    try:
        client.connect()
        print("[CONNECTED] TCP/TLS connection established.", flush=True)

        response = client.login(username, password)
        if response.get("status") != 200:
            raise ClientError(
                "login rejected: HTTP-style status %s (%s)"
                % (response.get("status"), response.get("message"))
            )
        logged_in = True
        print("[LOGIN OK] Authenticated as %s." % username, flush=True)

        listing = client.list_files()
        if listing.get("status") == 200:
            count = len(listing.get("data", {}).get("files", []))
            print("[LIST OK] Server returned %d file(s)." % count, flush=True)
        else:
            print("[LIST WARNING] %s" % listing.get("message", "LIST failed"), flush=True)

        print(
            "[HOLD] Keeping this authenticated client connected for %d seconds."
            % args.hold_seconds,
            flush=True,
        )
        print("[EVIDENCE] This window represents one real authenticated client.", flush=True)

        deadline = time.monotonic() + max(0, args.hold_seconds)
        while time.monotonic() < deadline:
            remaining = max(0, int(deadline - time.monotonic()))
            print("\r[ACTIVE] %s | closing in %02d sec " % (username, remaining),
                  end="", flush=True)
            time.sleep(1)
        print("\n[FINISH] Observation period completed.", flush=True)

    except (ClientError, OSError, Exception) as exc:
        print("\n[CLIENT FAILED] %s: %s" % (type(exc).__name__, exc), flush=True)
        exit_code = 1
    finally:
        if logged_in:
            try:
                response = client.logout()
                if response.get("status") == 200:
                    print("[LOGOUT OK] Session revoked.", flush=True)
                else:
                    print("[LOGOUT WARNING] %s" % response.get("message"), flush=True)
            except Exception as exc:
                print("[LOGOUT ERROR] %s" % exc, flush=True)
        client.close()

    try:
        input("\nClient %02d finished. Press Enter to close this window..." % args.id)
    except EOFError:
        pass
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
