"""Main web server launcher for RakshaCareLink."""

from __future__ import annotations

import argparse
import os
import webbrowser

from raksha_carelink.server import create_server


def main() -> None:
    parser = argparse.ArgumentParser(description="Run RakshaCareLink Web App Server")
    parser.add_argument("--host", default=os.environ.get("RAKSHA_CARELINK_HOST", "0.0.0.0"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("RAKSHA_CARELINK_PORT", "8090")))
    parser.add_argument("--open-browser", action="store_true", help="Open RakshaCareLink in default browser")
    args = parser.parse_args()

    server = create_server(host=args.host, port=args.port)
    url = f"http://127.0.0.1:{server.server_port}"
    print("=" * 68)
    print("  RakshaCareLink — Senior Safety, Offline SOS & Rural Referral Platform")
    print(f"  Web App URL : {url}")
    print("=" * 68)

    if args.open_browser:
        webbrowser.open(url)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down RakshaCareLink...")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
