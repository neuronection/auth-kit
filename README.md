<!-- NEURONECTION:HEADER:START -->
<div align="center">

# Auth Kit

Shared authentication tools for Neuronection applications.

[![License](https://img.shields.io/badge/license-Apache--2.0-green.svg)](LICENSE)

**[Documentation](#documentation)**

Part of the <a href="https://neuronection.com/"><picture><source media="(prefers-color-scheme: dark)" srcset="https://neuronection.com/logos/neuronection-dark.png?v=4"><img src="https://neuronection.com/logos/neuronection.png?v=4" height="22" align="middle" alt=""></picture>&nbsp;<picture><source media="(prefers-color-scheme: dark)" srcset="https://neuronection.com/logos/neuronection-wordmark-dark.png?v=4"><img src="https://neuronection.com/logos/neuronection-wordmark.png?v=4" height="14" align="middle" alt="Neuronection"></picture></a> family

</div>
<!-- NEURONECTION:HEADER:END -->

The security layer of the Neuronection assistant family. It provides opt-in modules with one implementation each for the family authentication contract: key-separated sessions and refresh tokens, password accounts, cookie and CSRF handling, instance access modes, Desktop Identity Mode, at-rest encryption, OAuth delegation, a secrets resolver, opaque credentials and a shared security test kit.

## Features

- Per-kind, key-separated tokens; refresh rotation with reuse detection; fail-closed instance access modes.
- Password, cookie/CSRF, audit, tenant interface and Desktop Identity Mode helpers behind one `install()` call.
- Optional modules for provider-delegation OAuth, sealed secret storage, at-rest Fernet encryption, opaque credentials and the 18-case security test kit.

## Install

Requires Python 3.12+.

```bash
pip install neuronection-auth-kit        # or: uv add neuronection-auth-kit
```

Optional native-device/MCP OAuth dependency surface (pinned `authlib` and `joserfc`; the module lands separately):

```bash
pip install 'neuronection-auth-kit[native-oauth]'   # or: uv add 'neuronection-auth-kit[native-oauth]'
```

## Quick start

```python
from pathlib import Path

from fastapi import FastAPI
from nx_auth import AuthConfig, KeyRing, install
from nx_auth.shell import generate_shell_secret
from nx_auth.sqlalchemy_stores import (
    SqlInstanceStore, SqlProfileStore, SqlSessionStore, SqlUserStore, create_all,
)
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

engine = create_engine("sqlite:///app.db")
create_all(engine)                      # or your own Alembic revision
factory = sessionmaker(engine)

app = FastAPI()
kit = install(
    app,
    config=AuthConfig(iss="myapp", identity_mode="server"),
    ring=KeyRing.load_or_generate(Path("secret.key"), "APP"),
    users=SqlUserStore(factory),
    sessions=SqlSessionStore(factory),
    profiles=SqlProfileStore(factory),
    instance=SqlInstanceStore(factory),
    shell_secret=generate_shell_secret(),   # desktop entrypoints only
)
```

That mounts the `/api/v1/auth/*` surface, the CSRF middleware and the session dependencies (`get_current_user`, `require_admin`). Desktop entrypoints set `AuthConfig(identity_mode="desktop")` (or `APP_IDENTITY_MODE=desktop`) to mount the per-boot desktop exchange.

## Security test kit

```python
from nx_auth.testing import CONTRACT_CASES, make_test_app, csrf_headers, forge_token
```

See [testing](docs/testing.md) for the shared checklist and [security](docs/security.md) for the threat model.

## Scope

- **In:** local password auth, sessions, cookies/CSRF, instance modes, Desktop Identity Mode, audit hook, tenants interface, opaque credentials, at-rest/secrets/OAuth modules and the test kit.
- **Out (demand-gated):** OIDC delegation, passkeys and TOTP; extension points are reserved.
- Stores are synchronous SQLAlchemy sessions; async-native apps implement the `nx_auth.protocols` interfaces.

<!-- NEURONECTION:DOCUMENTATION:START -->
## Documentation

| Task | Guides |
| --- | --- |
| Start | [Guides](docs/README.md) · [Architecture](docs/architecture.md) · [Integration](docs/integration.md) |
| Security | [Security notes](docs/security.md) · [Tokens and cookies](docs/tokens-and-cookies.md) · [OAuth](docs/oauth.md) · [Secrets](docs/secrets.md) · [Opaque credentials](docs/opaque-credentials.md) · [OAuth server](docs/oauth-server.md) |
| Reference | [Identity model](docs/identity-model.md) · [Endpoints](docs/endpoints.md) · [Enforcement](docs/enforcement.md) · [Desktop mode](docs/desktop-mode.md) · [Testing](docs/testing.md) |
<!-- NEURONECTION:DOCUMENTATION:END -->

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) for the development setup and verification gates and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) for community expectations.

<!-- NEURONECTION:SECURITY:START -->
## Security

Report vulnerabilities privately using the [security policy](SECURITY.md).
<!-- NEURONECTION:SECURITY:END -->

<!-- NEURONECTION:LICENSE:START -->
## License

[Apache License 2.0](LICENSE)
<!-- NEURONECTION:LICENSE:END -->
