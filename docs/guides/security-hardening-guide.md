# Security Hardening

For: system administrators who make a node safe before real use.

You will learn: what to set, how to check it, and what the node already does for you.

## The idea

A new node should be closed until you open it. Setup needs a token you choose. Partners come only from a signed registry. Your part is to set the secrets, control the network, and protect the database.

## Before go-live

Work down this list.

| Setting | What it is for | Required |
|---|---|---|
| `TSI_DX_NODE_BOOTSTRAP_TOKEN` | Allows first-time setup. No default | Yes, for first setup |
| `TSI_DX_NODE_JWT_SECRET` | Signs console sessions. A random value of 32 characters or more | Yes, in production |
| `TSI_DX_NODE_MODE` | `production` for real use | Yes |
| `TSI_DX_NODE_REGISTRY_TRUST_ROOT` | The registry signer's public key. Whoever controls this file controls whom you trust | Yes |
| `TSI_DX_NODE_ENV` | `development`, `local` or `dev` drop the `Secure` cookie flag for plain-http testing. Leave it as `production` (default) | Recommended |
| `TSI_DX_NODE_PROTOCOL` | `dpdp` for real use. Unset means `demo`, which is for synthetic data only | No |
| `TSI_DX_NODE_PEER_SCHEME` | Leave unset (`https`). `http` works only in test mode | No |
| `TSI_DX_NODE_MAINTENANCE_SECONDS` | How often old data is cleared. Default `3600` | No |

Then control the network and the data:

- Only partner nodes should reach your node's peer port.
- Only your node should reach a responder. The responder should also check `X-DX-Signature`. See [Responder authentication](synchronous-integration-guide.md#responder-authentication).
- Protect the database and its backups. Node keys are stored there as plain PEM text.
- In production, nothing between you and a partner may end TLS. Port `8443` serves node-to-node calls only, so it is safe to publish to partners. See [Mutual TLS](#mutual-tls-in-production).
- Port `8080` is plain HTTP. Put your own TLS proxy in front of it for the console and the Client API.

## All settings

| Variable | Meaning |
|---|---|
| `TSI_DX_NODE_MODE` | Required. `test` or `production`. Must equal the registry snapshot's `environment`. |
| `TSI_DX_NODE_PROTOCOL` | `demo` (default) or `dpdp`. Stored at first setup and cannot be changed; a node set to another refuses to start. |
| `TSI_DX_NODE_PROTOCOL_VERSION` | Optional. The protocol's wire version; both protocols have `1.0` only. |
| `TSI_DX_NODE_REGISTRY_FILE` | Path to the signed registry snapshot (JWS). |
| `TSI_DX_NODE_REGISTRY_TRUST_ROOT` | Path to the JWKS file with the registry signer's public key. Only this key is trusted. |
| `TSI_DX_NODE_PROFILE_DIR` | Directory holding the profile. |
| `TSI_DX_NODE_REGISTRY_POLL_SECONDS` | How often to check whether a refresh is due. |
| `TSI_DX_NODE_PEER_SCHEME` | `https` (default) or `http`. `http` is accepted only in test mode. |
| `TSI_DX_NODE_BOOTSTRAP_TOKEN`, `TSI_DX_NODE_JWT_SECRET` | Set both before exposing a node. |
| `TSI_DX_NODE_BRAND_NAME` | Optional display name for the console. |

With the registry file, trust root and profile directory not all set, the node refuses every peer call. The [release notes](../release/RELEASE-NOTES.md) has the full list and the gate state.

## Mutual TLS in production

Signatures prove who sent a message. Mutual TLS also proves who is at the other end of the connection, and hides the traffic from anyone in between.

It is on when `TSI_DX_NODE_MODE` is `production`. There is nothing else to switch on. In `test` mode it is off.

Both nodes show a certificate made from their transport key. Each accepts the other only if the registry lists that key. No certificate authority is involved. Names and expiry dates are not checked.

Set it up like this.

Step 1. Run the image built from this repository. It carries the Jetty part of mutual TLS.

Step 2. Publish port `8443`, so partners can reach it.

Step 3. Generate the transport key and put its public key in your registry entry.

Step 4. Give your address in the registry as `host:8443`, using the port partners reach.

Do not put anything that ends TLS between two nodes. A load balancer or gateway that passes TCP through is fine. A `trycloudflare.com` address is refused.

What is refused:

- A certificate whose key the registry does not list, or lists as suspended. The connection fails.
- A caller with no certificate on port `8443`. The connection fails.
- A peer call on port `8080`, which carries no certificate. The node answers `401`.
- A certificate that belongs to a different node than the one that signed the call. The node answers `401`.

The console and the Client API need no client certificate.

A node in production mode cannot exchange with a 0.4 node, which has no certificate to show.

If you replace your transport key, partners refuse you until the registry lists the new one.

Make each secret with:

```bash
openssl rand -hex 32
```

There is no default for the session secret. Outside development the node will not start without it. In development it makes a random one, so sessions end when the node restarts. Sample placeholder values are refused.

`docker-compose.yml` reads `TSI_DX_NODE_JWT_SECRET` from your `.env`. The older name `TSI_PRIVACY_VAULT_JWT_SECRET` still works.

### The setup token

1. Set the token.
2. Set up the node. Type the token in the Setup Token field of `init.html`.
3. Remove the token and restart.

With no token set, setup is refused (`503`). So nobody can take over a node through the setup page.

Use a different token on each node, and never commit it. The `dev-node-*-setup-token` values in `.env.node-*` are for local testing only.

## Check it

Run these against your node. Change the address to yours.

A wrong setup token is refused.

```bash
curl -s -o /dev/null -w '%{http_code}\n' -X POST http://localhost:8082/api/admin/registeradmin \
  -H "Content-Type: application/json" \
  -d '{"setup_token":"wrong","node_id":"X","node_role":"DF","fqdn":"x.example","network_port":8443,
       "email":"a@example.org","name":"a","password":"Passw0rd!x"}'
```

> Checkpoint: `401` if a token is set, `503` if it is removed.

A call with no signature is refused.

```bash
curl -s -o /dev/null -w '%{http_code}\n' -X POST http://localhost:8083/api/admin/transfers \
  -H "Content-Type: application/json" -H "X-DX-P2P-HANDSHAKE: DX-P2P-PROTOCOL-V1" \
  -d '{"_func":"receive_transfer_stream"}'
```

> Checkpoint: it prints `401`.

The full set. On the two local example nodes, [`06-negative-tests.sh`](../../examples/scripts/06-negative-tests.sh) tries about a hundred things that must be refused. The list is in the [scripts README](../../examples/scripts/README.md#negative-test-scenarios-06-negative-testssh). Run it on test nodes only, not on real ones.

## What the node does for you

### 1. Setup needs the token

`POST /api/admin/registeradmin` creates the node identity and the first administrator.

- The request must carry `setup_token`. It is compared in constant time.
- The token is checked before the database is touched. A caller without it cannot learn whether the node is set up.
- Two setup requests at once cannot both win. The second gets `409`.
- Once an administrator exists, setup returns `409`.

### 2. Console pages need a session

`dashboard`, `contracts`, `registry`, `transfers`, `apikeys`, `users`, `audit` and `settings` are served only with a valid session. Otherwise you are sent to the login page. `index.html`, `init.html`, `password_reset.html` and `/tour/` are public.

The session cookie is `HttpOnly` and `SameSite=Lax`, and `Secure` outside development. `Lax` keeps you signed in when you follow a link to the console. Every change through the API still needs the `Authorization` header.

### 3. Sign-in comes before reading the request

For `/api/admin/*`, the node checks your token before it reads the request body. So a stranger gets `401` and learns nothing from error messages. Only login, password reset and first setup work without a token. `/api/client/dx` needs `X-API-Key` and `X-API-Secret` first.

### 4. The peer header opens only peer functions

Nodes call each other with the header `X-DX-P2P-HANDSHAKE`. It is not a secret. It only selects a short list of functions.

| Route | Functions a peer may call |
|---|---|
| `/api/admin/contracts` | `receive_contract_invitation`, `confirm_invitation`, `decline_invitation`, `notify_participant_suspended`, `notify_contract_suspended`, `receive_contract_update` |
| `/api/admin/transfers` | `receive_transfer_stream`, `receive_sync_request` |

Everything else needs an administrator. Both `X-DX-FUNCTION` and the body's `_func` are checked. If you add a peer function, add it to `P2P_ALLOWED_FUNCS` in `InterceptingFilter`.

### 5. Every peer call is signed

This is what proves who is calling. Each call carries `X-DX-NODE-ID`, `X-DX-TARGET-NODE-ID`, `X-DX-TIMESTAMP`, `X-DX-REQUEST-ID` and `X-DX-SIGNATURE`. The signature covers these and the SHA-256 of the body.

The receiver answers `401` when:

- the call is unsigned;
- the signer is not a partner, or is `Inactive`;
- the signature is wrong;
- the time is more than 5 minutes off;
- the request id was used before;
- the call was meant for another node;
- the body names a different sender.

In test mode the signature alone proves the sender, so a TLS terminator may sit in front. In production mode the node also needs the sender's certificate. See [Mutual TLS](#mutual-tls-in-production).

### 6. The receiver checks again

A receiving node does not trust the sender to have masked the data. It checks the message against its own copy of the contract, and refuses with `400` if a field is wrong or unmasked. It does not mask a second time. A repeat of a transfer it already has is acknowledged, not stored again.

### 7. No file listings

A folder without a welcome page returns an error, not a list of files.

### 8. File names stay in the storage folder

A `file_name` can come from an application or a partner. It must be a plain name. `/`, `\`, `..`, `:` and control characters get `400`. Every read and write is checked to stay inside the storage folder. Each transfer has its own folder, named by its `transfer_id`. A `transfer_id` already used by another sender or contract gets `409`.

## Reporting a vulnerability

See [SECURITY.md](../../SECURITY.md). The trust model is in the [Architecture](../design/architecture.md#3-trust-and-security-model).
