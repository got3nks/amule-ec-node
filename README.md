# aMule EC Protocol - Node.js Implementation

This project provides a Node.js implementation of the aMule External Connections (EC) Protocol based on the [aMule EC Protocol HOWTO](https://wiki.amule.org/wiki/EC_Protocol_HOWTO).

Tested with aMule 3.0.1, and with master builds past it for the commands that
only exist there. Older cores, back to 2.3.3, keep working: a command the daemon
may not know is gated on the capability it advertises at connect time and is
never sent otherwise, and the rest degrade to the older reply.

## Features

- Communicate with aMule via EC protocol
- Send commands and receive status or transfer info

### Installation

```bash
git clone https://github.com/got3nks/amule-ec-node.git
cd amule-ec-node
npm install
```

### Example Usage

```bash
npm start
```

See [`examples/test.js`](examples/test.js) for usage.

### Options

```js
const client = new AmuleClient(host, port, password, {
  requestTimeout: 30000, // per-request timeout in ms, 0 disables it
  autoReconnect: true,      // reconnect when the connection drops
  encryption: 'require',    // 'require', 'prefer' or 'off'
  allowLegacyAuth: false    // permit the pre-SRP password challenge
});
```

With `autoReconnect: false`, a dropped connection rejects pending requests and
stops. Use it when your code rebuilds the client itself.

### Authentication and encryption

The client speaks three handshakes and picks one from the core's reply. One
AUTH_REQ serves every core, so no reconnect or retry is involved.

| Core | Handshake |
|---|---|
| 3.3.0 and later | SRP-6a, over a mandatory sealed channel |
| 3.1.0 to 3.2.0 | password challenge, over a sealed channel |
| 2.3.3 to 3.0.1 | password challenge, in the clear |

`client.session.srpAuthenticated` says which credential scheme was used, and
`client.session.encryptionState` what was negotiated.

**encryption** covers the channel: X25519 key agreement, then AES-128-GCM or
ChaCha20-Poly1305 per packet. `require` is the default; `prefer` uses it where
the core offers it; `off` never offers it. SRP always encrypts, so this only
affects the older handshakes.

**allowLegacyAuth** covers the credential. A core that does not offer SRP is
refused by default, because a missing `EC_TAG_SRP_B` cannot be told from an
attacker removing it, and the pre-SRP proof is offline-crackable by whoever
chose the salt. Loopback is always permitted: impersonating a core there already
needs local code execution, which can read the password out of `amule.conf`
anyway. For any other pre-SRP core, list it:

```js
new AmuleClient('192.168.1.50', 4712, pass, { allowLegacyAuth: ['192.168.1.50'] })
```

Private LAN ranges are deliberately not exempt. An address in `10/8` says
nothing about the transit, and one compromised device on the segment is enough.

`close()` is final. It also stops a reconnect that is already running. To
connect again, create a new client.

## License

MIT
