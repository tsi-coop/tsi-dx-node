# TSI DX Node

TSI DX Node is open-source software that lets organisations exchange data directly, under agreed contracts.

Today, organisations often share data through a common platform, a custom API or file uploads. Later, it is hard to show
what was sent, who received it and whether it was allowed.

With DX Node, each organisation runs its own node. Your application hands the data to your node. Your node checks it
against the contract, sends it straight to the other node and keeps a record. You keep your existing systems.

No central server holds the data. A list called the registry says who is in the network. There are two ways to use it:

- **Start your own network.** You maintain the registry and invite your partners.
- **Join a network.** A trusted party or an association maintains the registry. You join and become part of a
  decentralised network.

We are currently pilot testing in demo mode, with made-up data only. We will soon enable live mode, with mutual TLS
(mTLS) connections between nodes.

## Try it

Watch two organisations exchange data. One command starts two nodes on your machine, one for each organisation, and
they send records to each other directly. You need Linux, Docker with Compose, `openssl` and `python3`.

```bash
git clone https://github.com/tsi-coop/tsi-dx-node.git
cd tsi-dx-node/examples/demo
docker pull tsicoop/tsi-dx-node:latest
DX_IMAGE=tsicoop/tsi-dx-node:latest ./demo.py screens
```

Open the address it prints, choose a demo and run its steps one at a time. Each step shows what one side sent and what
the other received. Here a lending partner sends a loan file to a bank.
The lending partner sends the full PAN and phone number. The bank receives only the last four characters of each.
[See the screenshot](examples/demo/images/exchange.png).

**Looking inside a node.** On the screens, the "Consoles" line under each demo has a link to each party's node. Click "Show sign-in" on the same line for the email and password. Both nodes use the same sign-in. It is generated on your machine, so it is not published anywhere.

The demos also show:

- personal details masked before they leave the sender
- records that break the contract refused
- the contract the two sides agreed, and a record of each exchange, in each node's console

**The demos use synthetic data and are not for real use.**

| Demo | What it shows |
|---|---|
| [Cyber assurance](examples/demo/cyber-assurance/README.md) | A bank sees which of a vendor's controls are working |
| [Loans](examples/demo/loan-files/README.md) | Loan files, approvals and repayment reconciliation, with personal details masked |
| [Background verification](examples/demo/background-verification/README.md) | An employer asks, a verifier answers |

A new exchange on the demo pack is a set of JSON Schemas and a few files, with no Java. Follow
[your own use case](examples/demo/README.md#your-own-use-case).

A general-purpose **common pack** is planned, to help you take a project that started on the demo pack live. It is not
available yet.

Using DX Node for consent and data exchange under DPDP? Start with the [DPDP guide](docs/guides/dpdp-guide.md).

## Features

- Trust from a signed registry. There is no handshake and no manual partner list. A node exists only if the signed registry says so. The node verifies each snapshot and fails closed when it expires. A suspension takes effect at each node's next refresh, at most 12 hours later. An administrator can refresh at once.
- Contracts the receiver defines. The receiver states the schema and the anonymisation rules. Senders are invited, and accept or decline. (DPDP's standard services take their terms from the specification's profile instead.)
- Enforced at both ends. The sender validates and anonymises at source, so the fields the contract names do not leave in the clear, however deeply they are nested. The receiver checks again against its own copy of the contract.
- Signed, replay-protected messages between nodes, using identity keys each node already holds (EC P-256).
- Reliable delivery. Configurable retry with backoff, duplicate suppression, ordered sequence numbers, and a visible final failure with resend. A circuit breaker per partner and service protects sync calls.
- Inbound delivery to the application. Received packages are held as arrivals for the application to collect and acknowledge, with an optional signed webhook. A dead webhook loses nothing.
- Replies are checked. A sync reply is validated against the contract's response schema on both nodes.
- Trace and time budget. A trace id and time budget can be passed across nested sync calls. The trace id appears in both nodes' audit records.
- Evidence you can stand behind. An audit trail and a transfer log on both nodes, with the governed payload inspectable, and an audit export.
- Test mode and production mode. Test mode is for synthetic data. It accepts only a test registry and shows a banner on console pages after sign-in. A node refuses a registry from the other environment.
- White-label console. Set `TSI_DX_NODE_BRAND_NAME` to show your own name in place of "TSI DX Node".

## Learn more

| Stage | I want to... | Go to |
|---|---|---|
| 1. Install | Start two nodes and walk through the console | [Local Testing Guide](docs/guides/local-testing-guide.md) |
| | Run the whole exchange from scripts | [Example scripts](examples/scripts/README.md) |
| | Show an exchange between partner organisations | [Partner demo](examples/demo/README.md) |
| 2. Understand | See how it fits together and why | [Architecture](docs/design/architecture.md) |
| 3. Integrate | Send governed packages from my application | [Asynchronous Integration Guide](docs/guides/asynchronous-integration-guide.md) |
| | Make real-time governed calls | [Synchronous Integration Guide](docs/guides/synchronous-integration-guide.md) |
| 4. Trust and messages | Configure the registry, trust root and profile | [Registry and Profile Guide](docs/guides/registry-and-profile-guide.md) |
| | Build to the message shapes and error codes | [Message Formats Guide](docs/guides/message-formats-guide.md) |
| 5. Production | Review the deployment checklist | [Security Hardening Guide](docs/guides/security-hardening-guide.md) |
| | Use the DPDP pack | [DPDP guide](docs/guides/dpdp-guide.md) |
| Reference | See what changed | [Changelog](CHANGELOG.md) |

Production mode uses [mutual TLS](docs/guides/security-hardening-guide.md#mutual-tls-in-production) between nodes. Set
`TSI_DX_NODE_BOOTSTRAP_TOKEN` and a unique `TSI_DX_NODE_JWT_SECRET` before exposing a node. See the
[Security Hardening Guide](docs/guides/security-hardening-guide.md), the
[known limits](docs/design/architecture.md#known-limits-05) and [SECURITY.md](SECURITY.md) for reporting vulnerabilities.

## License

Apache 2.0. The specification is licensed separately in its own repository. You are free to fork, modify and customise the code.

Direct commits to `main` are restricted. To give a change back, email a short summary and a link to your branch to admin@tsicoop.org. Every contribution is reviewed for architectural alignment, readability and long-term maintenance before integration.
