# Using DX Node for DPDP

The DPDP pack is for consent and data exchange under India's data protection law. A node uses it when
`TSI_DX_NODE_PROTOCOL=dpdp` is set before first setup.

## The DPDP pack

The [DPDP Consent Managers: A Proposed Interoperability Protocol](https://github.com/tsi-coop/dpdp-interop-spec) specification defines a network of consent managers, fiduciaries and processors. DX Node with this pack is its reference implementation, one node built to it, and it will be held to the same conformance tests as any other. No node is claimed to conform yet, and the known gaps are listed in the specification repository. Anyone may build a node to the specification. TSI Coop builds both the specification and this node, so weigh the node accordingly: the specification, not the node, defines compatibility.

- One role per node, locked. A node is a Consent Manager (CM), a Data Fiduciary (DF) or a Data Processor (DP). The role is chosen at setup and the database refuses any later change.
- Role lock. A policy decides who may call whom, from registry entries only. A refusal is `ERR_ROLE_NOT_PERMITTED`.
- A CM carries consent, never data. A CM cannot create, host or accept a data contract, and its schemas must be closed.
- A profile defines the services. The node derives each channel from a versioned profile and the registry. The consent request and the erasure directive are sync; the principal's decision, bulk data and receipts are async. The hosting node sets a service's responder with `set_profile_responder`. See the [Registry and Profile Guide](registry-and-profile-guide.md).
- Messages follow the specification's shapes. Data messages carry the consent basis and an opaque subject token, never the person's handle. See the [Message Formats Guide](message-formats-guide.md).
- Signed artefacts travel unchanged through the built-in `DPDP-ARTEFACTS` contract. The application holds the signing keys.

The pack implements the specification's Core. Its extension packs are not built yet. The node never judges whether a consent is valid or whether data may be processed. A passing run shows the protocol behaved as specified; it does not show that data was erased, and it does not certify compliance with the Act or Rules.

The specification repository has a four-node demo in `reference/`: a CM pair, a fiduciary and a processor run one principal's consent, withdrawal and erasure, and the specification's verifier checks the records offline. It needs this repository's `db/` folder and an image built from it.

> 0.4 was a clean break from 0.3. There is no upgrade path and no 0.3/0.4 interoperability. See the [Changelog](../../CHANGELOG.md).

## Quick start

You need Docker with Docker Compose v2, and a terminal. The example scripts use a local build, so you also need JDK 17 and Maven.

1. Clone the repository:
   ```bash
   git clone https://github.com/tsi-coop/tsi-dx-node.git tsi-dx-node-eval
   cd tsi-dx-node-eval
   ```
2. Build the image and start two nodes. This example uses the DPDP pack: Node A is a data fiduciary and Node B its processor. It takes them through setup, a data contract, an async transfer, a sync call and about a hundred negative checks:
   ```bash
   mvn -q clean package -DskipTests && docker build -t tsi-dx-node .
   docker network create tsi-p2p-net      # once; ignore "already exists"
   cd examples/scripts && ./stack.sh up
   ```
3. Run the example scripts (needs `curl`, `jq`, `openssl`, `base64` and `mvn`):
   ```bash
   ./run-all.sh
   ```
4. Open Node A at <http://localhost:8082> and Node B at <http://localhost:8083>. Sign in as `admin@example.org` with the example password from the scripts README. Look at Registry, Data Contracts, Transfer Logs (including Arrivals) and API Keys.

`stack.sh` starts both nodes with their own databases and a mock responder, in test mode. The nodes start before a registry exists and wait for it, and the scripts create one for the local run. `./stack.sh down` stops them and keeps the data. `./stack.sh reset` also deletes their volumes. Use a new volume, never a 0.3 one.

Free host ports needed: `8082`, `8083`, `8443`, `9443`, `5434` and `5435`.

## The setup token

First-time setup (the node identity and the first administrator) is refused unless the request carries the value of `TSI_DX_NODE_BOOTSTRAP_TOKEN`. There is no default. The repository ships development values in `.env.node-a` and `.env.node-b`, which the example scripts use, so a local trial needs no change.

For anything beyond a local trial, generate a different token per node and keep it out of version control:

```bash
sed -i "s/^TSI_DX_NODE_BOOTSTRAP_TOKEN=.*/TSI_DX_NODE_BOOTSTRAP_TOKEN=$(openssl rand -hex 32)/" .env.node-a
sed -i "s/^TSI_DX_NODE_BOOTSTRAP_TOKEN=.*/TSI_DX_NODE_BOOTSTRAP_TOKEN=$(openssl rand -hex 32)/" .env.node-b
export SETUP_TOKEN_A=<value from .env.node-a> SETUP_TOKEN_B=<value from .env.node-b>   # for the example scripts
```

Enter the value in the Setup Token field of `/init.html`, or pass it as `setup_token` to `registeradmin`. Once the node is initialised the token can be removed.
