"""Decode and verify Tapis access tokens signed with a tenant's public key."""

from functools import lru_cache
from typing import Any

import jwt
import requests

DEFAULT_ADMIN_URL = "https://admin.tapis.io"
DEFAULT_TIMEOUT = 10.0
TENANT_CLAIM = "tapis/tenant_id"


class TenantLookupError(RuntimeError):
    """Raised when a tenant's public key cannot be retrieved."""


def decode_unverified(token: str) -> dict[str, Any]:
    """Return the token's claims without checking its signature.

    Use only to inspect a token; never trust these claims for authorization.
    """
    return jwt.decode(token, options={"verify_signature": False})


def get_tenant(
    tenant_id: str,
    *,
    admin_url: str = DEFAULT_ADMIN_URL,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Fetch a tenant's record from the Tapis tenants service."""
    url = f"{admin_url.rstrip('/')}/v3/tenants/{tenant_id}"
    try:
        rsp = requests.get(url, timeout=timeout)
        rsp.raise_for_status()
        return rsp.json()["result"]
    except (requests.RequestException, ValueError, KeyError) as exc:
        raise TenantLookupError(f"Could not fetch tenant {tenant_id!r} from {url}: {exc}") from exc


@lru_cache(maxsize=32)
def get_tenant_public_key(
    tenant_id: str,
    *,
    admin_url: str = DEFAULT_ADMIN_URL,
    timeout: float = DEFAULT_TIMEOUT,
) -> str:
    """Return and cache the public key for a tenant."""
    tenant = get_tenant(tenant_id, admin_url=admin_url, timeout=timeout)
    try:
        return tenant["public_key"]
    except KeyError as exc:
        raise TenantLookupError(f"Tenant {tenant_id!r} has no public_key") from exc


def decode_token(
    token: str,
    *,
    public_key: str | None = None,
    tenant_id: str | None = None,
    admin_url: str = DEFAULT_ADMIN_URL,
    algorithms: list[str] | None = None,
    **decode_kwargs: Any,
) -> dict[str, Any]:
    """Verify a Tapis token's signature and expiry, and return its claims.

    If public_key is not given, it is fetched from the tenants service for
    the tenant from the token's own tapis/tenant_id claim when
    the tenant is not given. Extra keyword arguments can also be passed in.

    Raises jwt.InvalidTokenError if the token does not verify.
    """
    if public_key is None:
        if tenant_id is None:
            tenant_id = decode_unverified(token).get(TENANT_CLAIM)
            if not tenant_id:
                raise jwt.InvalidTokenError(f"Token has no {TENANT_CLAIM!r} claim; pass tenant_id or public_key")
        public_key = get_tenant_public_key(tenant_id, admin_url=admin_url)
    if algorithms is None:
        algorithms = ["RS256"]
    return jwt.decode(token, public_key, algorithms=algorithms, **decode_kwargs)
