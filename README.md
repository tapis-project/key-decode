# key-decode

Decode and verify Tapis access tokens. The public signing key is fetched from the
Tapis tenants service (`https://admin.tapis.io/v3/tenants/<tenant>`) and
cached per tenant.

## Install

```bash
uv add "key-decode @ git+https://github.com/tapis-project/key-decode"
```

## Use as a library

```python
import key_decode

claims = key_decode.decode_token(access_token)   # verifies signature + expiry
claims["tapis/username"]

# Provide the tenant instead of trusting the token's claim
claims = key_decode.decode_token(access_token, tenant_id="tacc")

# Use your own key
claims = key_decode.decode_token(access_token, public_key=PUBLIC_KEY)

# Inspect without verifying
key_decode.decode_unverified(access_token)

key_decode.get_tenant_public_key("tacc")
```

## Use from the command line

```bash
uv run key-decode "$TOKEN"
```

Options: `--tenant`, `--admin-url`, `--no-verify`. With no token argument it
reads the token from stdin.
