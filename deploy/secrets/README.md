# deploy/secrets

Secret files for the compose stack. Everything here except this README and
`.gitignore` is ignored by git. Generate them before the first `up`:

```sh
cd deploy/secrets
umask 022
openssl rand -hex 32 > secret.key            # --secret-key-file: 32 bytes, raw/hex/base64
openssl rand -hex 32 > oidc_client_secret    # shared by Dex (secretEnv) and the server
```

| File | Used by |
|---|---|
| `secret.key` | `approval` (`APPROVAL_SECRET_KEY_FILE`): seals callback and webhook secrets and unsubscribe links. Losing it invalidates them; rotate by re-issuing (`approval callbacks <client> --rotate`, re-adding webhooks). |
| `oidc_client_secret` | `approval` (`APPROVAL_OIDC_CLIENT_SECRET_FILE`) and `dex` |

Compose mounts these as bind-mounted secrets with host permissions. The
server runs as uid 1000 and Dex as its own uid, so for this dev stack they
are world-readable (`umask 022`). In production, give each file to its
consumer only (0400, owned by the service uid) or use your orchestrator's
secret store.
