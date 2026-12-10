"""Command line: key-decode TOKEN prints the verified claims as JSON."""

import argparse
import json
import sys
import jwt

from key_decode.tapis import DEFAULT_ADMIN_URL, TenantLookupError, decode_token, decode_unverified


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="key-decode", description="Decode and verify a Tapis access token.")
    parser.add_argument("token", nargs="?", help="the JWT; read from stdin if omitted")
    parser.add_argument("--tenant", help="tenant id to fetch the key for (default: the token's own claim)")
    parser.add_argument("--algorithms", nargs="+", help="algorithm used to decode token (default: RS256); add -- before token if it follows this option or it will be read as an algorithm")
    parser.add_argument("--admin-url", default=DEFAULT_ADMIN_URL, help="Tapis tenants service base URL")
    parser.add_argument("--no-verify", action="store_true", help="skip signature and expiry checks")
    args = parser.parse_args(argv)

    token = (args.token or sys.stdin.read()).strip()
    try:
        if args.no_verify:
            claims = decode_unverified(token)
        else:
            claims = decode_token(token, tenant_id=args.tenant, admin_url=args.admin_url, algorithms=args.algorithms)
    except (jwt.InvalidTokenError, TenantLookupError) as exc:
        print(f"key-decode: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(claims, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
