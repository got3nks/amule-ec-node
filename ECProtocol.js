"use strict";

const util = require('util')
const net = require("net");
const crypto = require("crypto");
const {
  EC_OPCODES,
  EC_TAGS,
  EC_TAG_TYPES,
  EC_FLAGS,
  EC_TAGCOUNT_SENTINEL,
  PROTOCOL_VERSION
} = require("./ECDefs");

const ECCrypt = require("./ECCrypt");
const ECSrp = require("./ECSrp");

const DEBUG = false;

// Advertised to the daemon at AUTH_REQ. Read from package.json so the version
// we announce cannot drift from the one we ship.
const { name: CLIENT_NAME, version: CLIENT_VERSION } = require("./package.json");

class ECProtocol {
  /**
   * @param {string} host - aMule EC host (default '127.0.0.1')
   * @param {number} port - aMule EC port (default 4712)
   * @param {string} password - EC access password (default 'password')
   * @param {Object} [options] - Additional options:
   * @param {number} [options.requestTimeout] - Per-request timeout in ms (default 30000)
   * @param {boolean} [options.autoReconnect] - Reconnect when the socket drops (default true)
   * @param {boolean|string[]} [options.allowLegacyAuth] - Permit the pre-SRP
   *   password challenge against a core that does not offer SRP. Loopback is
   *   always permitted, because impersonating a core there already needs local
   *   code execution, which can read the password out of amule.conf anyway.
   *   Anything else must be listed, or `true` to permit any host. Default false:
   *   a missing EC_TAG_SRP_B cannot be told from an attacker removing it, and
   *   the pre-SRP proof is offline-crackable by whoever chose the salt.
   * @param {string} [options.encryption] - 'require' (default), 'prefer' or 'off'.
   *   'prefer' offers the encrypted channel and uses it when the core answers, so
   *   a 2.3.3 core still works. 'require' refuses to authenticate without it,
   *   which is the hardened setting: under 'prefer' an on-path attacker can strip
   *   the offer and get the handshake in the clear.
   */
  constructor(host = '127.0.0.1', port = 4712, password = 'password', options = {}) {
    this.host = host;
    this.port = port;
    this.password = password;
    this.socket = null;
    this.bufferedData = Buffer.alloc(0);
    // Set by close() and never cleared: a closed client must not come back.
    this.closed = false;
    this.autoReconnect = options.autoReconnect !== undefined ? options.autoReconnect : true;
    this.reconnecting = false;
    // Set while reconnect() is waiting between attempts; see sleep().
    this.cancelRetryDelay = null;
    this.pendingRequests = [];
    // Per-request timeout in ms (0 = disabled). Default 30s.
    this.requestTimeout = options.requestTimeout !== undefined ? options.requestTimeout : 30000;
    // Consecutive timeout counter - after 2 in a row, destroy socket to trigger reconnect
    this.consecutiveTimeouts = 0;
    // Tag names the daemon advertised on its EC_OP_AUTH_OK reply, e.g.
    // "EC_TAG_CAN_SHAREDDIRS_CONFIG". Empty until authenticate() runs, and
    // repopulated on every (re)authentication.
    this.serverCapabilities = new Set();
    // Transmission-layer flags stamped on every packet we send. Starts at the
    // historical value and only grows once a capability is echoed; reset on
    // each authentication so a reconnect to an older daemon drops back down.
    this.txFlags = EC_FLAGS.EC_FLAG_BASE;
    // Capabilities offered at AUTH_REQ. Both are inert against a daemon that
    // does not echo them, so the default is safe all the way back to 2.3.3.
    // Pass options.offeredCapabilities to narrow it (e.g. [] to negotiate
    // nothing and keep the pre-negotiation wire behaviour exactly).
    this.offeredCapabilities = options.offeredCapabilities !== undefined
      ? options.offeredCapabilities
      : ['EC_TAG_CAN_LARGE_TAG_COUNT', 'EC_TAG_CAN_PARTIAL_UPDATE'];
    this.encryption = options.encryption !== undefined ? options.encryption : 'require';
    this.allowLegacyAuth = options.allowLegacyAuth !== undefined ? options.allowLegacyAuth : false;
    if (!['prefer', 'require', 'off'].includes(this.encryption)) {
      throw new Error(`Unknown encryption option: ${this.encryption}`);
    }
    this.aead = new ECCrypt.Session();
    // Which credential scheme the last login used. Null until authenticated.
    this.srpAuthenticated = null;
  }

  /**
   * Whether this peer may use the pre-SRP password challenge.
   *
   * Decided from the connected socket, not the configured host: 'localhost' can
   * be pointed anywhere, and a hostname can resolve either way. Private LAN
   * ranges are deliberately not exempt. An address in 10/8 says nothing about
   * the transit, as ExternalConn.cpp notes itself about a WireGuard endpoint
   * looking local, and one compromised device on the segment is enough.
   */
  legacyAuthPermitted() {
    const peer = this.socket?.remoteAddress;
    if (peer === '127.0.0.1' || peer === '::1' || peer === '::ffff:127.0.0.1') return true;
    if (this.allowLegacyAuth === true) return true;
    return Array.isArray(this.allowLegacyAuth) &&
      (this.allowLegacyAuth.includes(this.host) || this.allowLegacyAuth.includes(peer));
  }

  /** Whether this connection's traffic is sealed, and with which cipher. */
  get encryptionState() {
    return this.aead.ready
      ? { encrypted: true, cipher: this.aead.cipher, cipherName: this.aead.name }
      : { encrypted: false, cipher: ECCrypt.CIPHER.NONE, cipherName: null };
  }

  /**
   * Whether the daemon advertised a capability on its AUTH_OK reply.
   * @param {string} tagName - e.g. "EC_TAG_CAN_SHAREDDIRS_CONFIG"
   * @returns {boolean}
   */
  hasCapability(tagName) {
    return this.serverCapabilities.has(tagName);
  }

  async connect() {
    return new Promise((resolve, reject) => {
      const socket = new net.Socket();
      this.socket = socket;

      const onError = (err) => reject(err);
      // close() can destroy the socket before it connects. That emits 'close'
      // but not 'error', and would otherwise leave this promise pending forever.
      const onClose = () => reject(new Error("Connection closed before it was established"));
      socket.once("error", onError);
      socket.once("close", onClose);

      socket.connect(this.port, this.host, () => {
        if(DEBUG) console.log("Connected to aMule EC interface");
        socket.removeListener("error", onError);
        socket.removeListener("close", onClose);
        this.setupSocketListeners(socket);
        resolve();
      });
    });
  }

  shouldReconnect() {
    return !this.closed && this.autoReconnect && !this.reconnecting;
  }

  setupSocketListeners(socket = this.socket) {
    socket.on("close", async () => {
      this.rejectPendingRequests(new Error("Connection closed"));

      if (this.shouldReconnect()) {
        console.warn("[ECProtocol] Connection closed. Attempting reconnect...");
        // An async listener has no caller to catch for it.
        await this.reconnect().catch(err =>
          console.error("[ECProtocol] Reconnect aborted:", err.message));
      }
    });

    socket.on("error", async (err) => {
      console.error("[ECProtocol] Socket error:", err.message);

      this.rejectPendingRequests(err);

      if (!socket.destroyed) socket.destroy();

      if (this.shouldReconnect()) {
        await this.reconnect().catch(e =>
          console.error("[ECProtocol] Reconnect aborted:", e.message));
      }
    });
  }

  rejectPendingRequests(error) {
    while (this.pendingRequests.length > 0) {
      const request = this.pendingRequests.shift();
      if (this.socket) {
        this.socket.removeListener("data", request.onData);
      }
      request.reject(error);
    }
  }

  close() {
    // Outside the socket check: between reconnect attempts there is no socket,
    // and the retry loop still has to see the flag.
    this.closed = true;
    // A pending backoff timer would otherwise hold the event loop open for up
    // to a minute after close().
    if (this.cancelRetryDelay) this.cancelRetryDelay();
    this.rejectPendingRequests(new Error("Connection manually closed"));
    if (this.socket) {
      this.socket.end();
      this.socket.destroy();
      this.socket = null;
    }
  }

  /**
   * Delay before the next attempt, doubling from `baseMs` up to `maxMs`.
   *
   * Half of each delay is fixed and half is random, so several clients watching
   * one core do not line their retries up with each other.
   */
  backoffDelay(attempt, baseMs, maxMs) {
    const ceiling = Math.min(maxMs, baseMs * 2 ** attempt);
    return Math.round(ceiling / 2 + Math.random() * (ceiling / 2));
  }

  /** Sleep that close() can cut short, so a closed client stops waiting. */
  sleep(ms) {
    return new Promise(resolve => {
      const done = () => {
        clearTimeout(timer);
        this.cancelRetryDelay = null;
        resolve();
      };
      const timer = setTimeout(done, ms);
      this.cancelRetryDelay = done;
    });
  }

  /**
   * Reconnect, backing off between attempts.
   *
   * A flat 10s six times was wrong in both directions. A daemon that is only
   * restarting answers again in about a second, so the first retry waited nine
   * seconds longer than it needed to. And all six attempts landed inside the
   * core's failure window, which by default admits ten failures a minute before
   * locking the address out for five, so one round of retries spent most of that
   * budget. Backing off starts sooner and spreads the later attempts past the
   * window.
   *
   * Does not throw. It runs from a socket event handler, where a rejection has
   * no caller and would take the process down; giving up calls onReconnectFailed
   * instead.
   *
   * @returns {Promise<boolean>} true once authenticated again
   */
  async reconnect(retries = 8, baseDelayMs = 1000, maxDelayMs = 60000) {
    if (this.reconnecting || this.closed) return false;
    this.reconnecting = true;

    if (this.socket) {
      this.rejectPendingRequests(new Error("Reconnecting"));
      this.socket.removeAllListeners();
      if (!this.socket.destroyed) {
        this.socket.destroy();
      }
      this.socket = null;
    }
    
    for (let i = 0; i < retries; i++) {
      if (this.closed) break;
      try {
        if(DEBUG) console.log(`[ECProtocol] Reconnection attempt ${i + 1}...`);
        await this.connect();
        if (this.closed) break;
        if(DEBUG) console.log(`[ECProtocol] Authentication attempt ${i + 1}...`);
        await this.authenticate();
        if (this.closed) break;
        console.log("[ECProtocol] Reconnected and authenticated successfully.");
        this.consecutiveTimeouts = 0;
        this.reconnecting = false;
        // Notify subclasses to clear incremental state (XOR buffers, update caches)
        if (typeof this.onReconnected === 'function') this.onReconnected();
        return true;
      } catch (err) {
        // close() mid-attempt makes connect() or authenticate() fail; that is
        // not a reason to try again.
        if (this.closed) break;
        console.warn(`[ECProtocol] Reconnect attempt ${i + 1} failed:`, err.message);
        if (i < retries - 1) {
          await this.sleep(this.backoffDelay(i, baseDelayMs, maxDelayMs));
        }
      }
    }

    this.reconnecting = false;
    if (this.closed) {
      if (this.socket) {
        this.socket.destroy();
        this.socket = null;
      }
      return false;
    }
    const err = new Error(`Unable to reconnect after ${retries} attempts`);
    console.error(`[ECProtocol] ${err.message}`);
    if (typeof this.onReconnectFailed === 'function') this.onReconnectFailed(err);
    return false;
  }

  /*
   * Encode a tag/children count, mirroring readTagCount().
   *
   * Once EC_FLAG_LARGE_TAG_COUNT is set, a literal count of 0xFFFF can no
   * longer be written as a plain uint16: the peer would read it as the
   * sentinel and consume four bytes that are not there. This client never
   * builds a packet that large, but the codec should not depend on that.
   */
  writeTagCount(count) {
    const largeCount = (this.txFlags & EC_FLAGS.EC_FLAG_LARGE_TAG_COUNT) !== 0;
    if (largeCount && count >= EC_TAGCOUNT_SENTINEL) {
      const buf = Buffer.alloc(6);
      buf.writeUInt16BE(EC_TAGCOUNT_SENTINEL, 0);
      buf.writeUInt32BE(count, 2);
      return buf;
    }
    if (count > EC_TAGCOUNT_SENTINEL) {
      throw new Error(
        `Cannot encode ${count} tags without EC_TAG_CAN_LARGE_TAG_COUNT (peer did not advertise it)`
      );
    }
    const buf = Buffer.alloc(2);
    buf.writeUInt16BE(count, 0);
    return buf;
  }

  /*
   * Build a tag.
   */
  createTag(tagId, tagType, value, children = []) {
    if(tagType===undefined) throw new Error('Called createTag with undefined tagType');
    
    // Determine if children exist and mark the tagId accordingly (lowest bit set if there are children)
    const hasChildren = Array.isArray(children) && children.length > 0;
    // Shift tagId one bit to the left so that the lowest bit is free:
    let encodedTagId = tagId << 1;
    if (hasChildren) encodedTagId |= 1;

    // Build children block first
    let childrenContent = Buffer.alloc(0);
    let countWidth = 0;
    if (hasChildren) {
      const countBuf = this.writeTagCount(children.length);
      countWidth = countBuf.length;
      const childBuffers = children.map(c =>
        this.createTag(c.tagId, c.tagType, c.value, c.children || [])
      );
      childrenContent = Buffer.concat([countBuf, ...childBuffers]);
    }

    // Now build valueBuffer (only if the tag has its own value)
    let valueBuffer = Buffer.alloc(0);
    if (!hasChildren || value !== undefined) {
      switch (tagType) {
        case EC_TAG_TYPES.EC_TAGTYPE_STRING:
          // For strings, we use UTF-8 with a terminating null byte.
          valueBuffer = Buffer.from(value + "\0", "utf8");
          break;
        case EC_TAG_TYPES.EC_TAGTYPE_UINT32:
          valueBuffer = Buffer.alloc(4);
          valueBuffer.writeUInt32BE(value, 0);
          break;
        case EC_TAG_TYPES.EC_TAGTYPE_UINT16:
          valueBuffer = Buffer.alloc(2);
          valueBuffer.writeUInt16BE(value, 0);
          break;
        case EC_TAG_TYPES.EC_TAGTYPE_UINT8:
          valueBuffer = Buffer.alloc(1);
          valueBuffer.writeUInt8(value, 0);
          break;
        case EC_TAG_TYPES.EC_TAGTYPE_IPV4:
          const {ip, port} = value;
          const parts = ip.split('.').map(Number);
          valueBuffer = Buffer.alloc(6);

          // IP little-endian
          valueBuffer[0] = parts[0];
          valueBuffer[1] = parts[1];
          valueBuffer[2] = parts[2];
          valueBuffer[3] = parts[3];

          // Port big-endian (network order)
          valueBuffer.writeUInt16BE(port, 4);
          break;
        case EC_TAG_TYPES.EC_TAGTYPE_CUSTOM:
          // Raw bytes, or none at all: the AEAD/SRP fields and empty marker tags.
          if (value === undefined || value === null) {
            valueBuffer = Buffer.alloc(0);
          } else if (Buffer.isBuffer(value)) {
            valueBuffer = value;
          } else {
            throw new Error("A CUSTOM tag needs a Buffer");
          }
          break;
        case EC_TAG_TYPES.EC_TAGTYPE_HASH16:
          if (typeof value === "string") {
            // Assumes hexadecimal string format.
            valueBuffer = Buffer.from(value, "hex");
          } else if (Buffer.isBuffer(value)) {
            valueBuffer = value;
          } else {
            throw new Error("Invalid HASH16 value; expected hex string or Buffer");
          }
          break;
        default:
          throw new Error(`Unsupported tag type: 0x${tagType.toString(16)}`);
      }
    }

    // Total payload length includes children + value
    // The count field itself is not part of the declared payload length, and it
    // is no longer always 2 bytes wide.
    let payloadLength = childrenContent.length + valueBuffer.length;
    if(hasChildren) payloadLength = payloadLength - countWidth;

    const header = Buffer.alloc(7);
    header.writeUInt16BE(encodedTagId, 0); // 2 bytes: tag name
    header.writeUInt8(tagType, 2);         // 1 byte: tag type
    header.writeUInt32BE(payloadLength, 3); // 4 bytes: tag payload length

    if(DEBUG) {
      console.log(
        `[TAG] id=0x${tagId.toString(16)} (encoded=0x${encodedTagId.toString(16)}), ` +
        `type=0x${tagType.toString(16)}, hasChildren=${hasChildren}, ` +
        `payloadLength=${payloadLength}`
      );
      if (hasChildren) {
        console.log(`[CHILD TAGS] childrenContent: ${childrenContent.toString("hex")}`);
      }
    }

    return Buffer.concat([header, childrenContent, valueBuffer]);
  }

  /*
   * Build a complete EC packet.
   *
   * The transmission layer starts with a 4-byte flag field (always 0x20 in our plain case)
   * followed by a 4-byte payload length. The application layer then contains:
   *  1-byte opcode, 2-byte tag count, then the tag buffers.
   */
  buildPacket(opcode, tags) {
    // Transmission layer: 4 bytes flags. EC_FLAG_BASE on its own until a
    // capability is negotiated; see this.txFlags.
    const flags = Buffer.alloc(4);
    flags.writeUInt32BE(this.txFlags, 0);

    // Build application layer.
    const opcodeBuf = Buffer.from([opcode]);
    const tagCountBuf = this.writeTagCount(tags.length);
    const tagsBuf = Buffer.concat(tags);
    let appData = Buffer.concat([opcodeBuf, tagCountBuf, tagsBuf]);

    // Seal last, so the header the receiver needs to find the body stays clear.
    if (this.aead.txEnabled) {
      appData = this.aead.seal(appData);
      flags.writeUInt32BE(this.txFlags | EC_FLAGS.EC_FLAG_ENCRYPTED, 0);
    } else {
      this.aead.writeDone();
    }

    // Payload length (application data) is written as 4 bytes.
    const lengthBuf = Buffer.alloc(4);
    lengthBuf.writeUInt32BE(appData.length, 0);

    const packet = Buffer.concat([flags, lengthBuf, appData]);
    if(DEBUG) {
      console.log(`[PACKET STRUCTURE CHECK] flags=${flags.toString('hex')}, length=${lengthBuf.toString('hex')}`);
      console.log(`[PACKET] opcode=0x${opcode.toString(16)}, ` +
                  `tagCount=${tags.length}, ` +
                  `appDataLen=${appData.length}, ` +
                  `totalLen=${packet.length}`);
      console.log(`Final packet hex:\n${packet.toString('hex')}`);
    }
    return packet;
  }

  /*
   * Send a packet to the server and resolve with the parsed reply.
   * Rejects with a timeout error if no complete response arrives
   * within this.requestTimeout ms (0 = no timeout).
   */
  async sendPacket(opcode, tags = []) {
    return new Promise((resolve, reject) => {
      let buffer = Buffer.alloc(0);
      let timer = null;
      let settled = false;

      const cleanup = () => {
        if (timer) { clearTimeout(timer); timer = null; }
        const index = this.pendingRequests.findIndex(r => r.onData === onData);
        if (index !== -1) {
          this.pendingRequests.splice(index, 1);
        }
        if (this.socket) {
          this.socket.removeListener("data", onData);
        }
      };

      const onData = (data) => {
        try {
          buffer = Buffer.concat([buffer, data]);

          if (buffer.length < 8) {
            return; // Wait until we have at least the header
          }

          const payloadLength = buffer.readUInt32BE(4);
          const expectedLength = payloadLength + 8;

          if (buffer.length < expectedLength) {
            return; // Wait for more data
          }

          settled = true;
          cleanup();
          this.consecutiveTimeouts = 0; // Successful response - reset timeout counter

          // Process the full packet
          const parsed = this.parsePacket(buffer);
          if(DEBUG) console.log("Received packet", util.inspect(parsed, {showHidden: false, depth: null, colors: true}));

          resolve(parsed);
        } catch (err) {
          settled = true;
          cleanup();
          reject(err);
        }
      };

      // Send the packet
      try {
        if (!this.socket || this.socket.destroyed) {
          throw new Error("Socket is not connected");
        }

        const packet = this.buildPacket(opcode, tags);
        this.pendingRequests.push({ resolve, reject, onData });
        this.socket.on("data", onData);
        this.socket.write(packet);

        // Start timeout if configured
        if (this.requestTimeout > 0) {
          timer = setTimeout(() => {
            if (settled) return;
            settled = true;
            cleanup();
            this.consecutiveTimeouts++;
            const opcodeStr = this.getKeyByValue(EC_OPCODES, opcode);

            // After 2 consecutive timeouts, the connection is likely dead.
            // Destroy the socket to trigger the 'close' handler → automatic reconnect.
            if (this.consecutiveTimeouts >= 2 && this.socket && !this.socket.destroyed) {
              console.warn(`[ECProtocol] ${this.consecutiveTimeouts} consecutive timeouts - destroying socket to trigger reconnect`);
              this.socket.destroy();
            }

            reject(new Error(`Request timed out after ${this.requestTimeout}ms (opcode: ${opcodeStr})`));
          }, this.requestTimeout);
        }
      } catch (err) {
        settled = true;
        cleanup();
        reject(err);
      }
    });
  }

  // Reverse lookup helper
   getKeyByValue(obj, value) {
    return Object.entries(obj).find(([_, v]) => v === value)?.[0] || `UNKNOWN (${value})`;
  }

  /*
   * Parse an incoming packet.
   *
   * The packet starts with:
   * - 4-byte flags,
   * - 4-byte payload length,
   * - Then the application layer: 1-byte opcode, 2-byte tag count, then tags.
   */
  parsePacket(buffer) {
    const flags = buffer.readUInt32BE(0);
    const payloadLength = buffer.readUInt32BE(4);

    let body = buffer.slice(8, 8 + payloadLength);
    if ((flags & EC_FLAGS.EC_FLAG_ENCRYPTED) !== 0) {
      if (!this.aead.ready) {
        throw new Error("Received a sealed packet before the keys were installed");
      }
      body = this.aead.open(body);
    } else if (this.aead.rxStrict) {
      // Plaintext once logged in is refused rather than read: accepting it would
      // let an on-path attacker strip the sealing. Not applied during the
      // handshake, where a refusal legitimately arrives in clear.
      throw new Error("Received a plaintext packet on an encrypted connection");
    }

    let offset = 0;
    const opcode = body.readUInt8(offset);
    const opcodeStr=this.getKeyByValue(EC_OPCODES, opcode);
    offset += 1;
    const buf = body;

    // Whether counts in THIS packet use the sentinel-extended format. Read from
    // the packet's own flags rather than from connection state, so the bytes
    // describe themselves. A daemon that never negotiated it, 2.3.3 included,
    // leaves the bit clear, and then 0xFFFF is a literal count of 65535 and no
    // follow-up bytes may be consumed.
    const largeCount = (flags & EC_FLAGS.EC_FLAG_LARGE_TAG_COUNT) !== 0;
    const counted = this.readTagCount(buf, offset, largeCount);
    const tagCount = counted.count;
    offset = counted.newOffset;

    if(DEBUG) console.log('Processing tags of ',{ flags, payloadLength, opcode, tagCount, largeCount });

    let tags = [];
    for (let i = 0; i < tagCount; i++) {
      const result = this.readTag(buf, offset, largeCount);
      tags.push(result.tag);
      offset = result.newOffset;
    }

    return { flags, payloadLength, opcode, opcodeStr, tagCount, tags };
  }

  /*
   * Read a tag/children count, honouring the sentinel-extended format.
   *
   * Plain form is a uint16. Under EC_FLAG_LARGE_TAG_COUNT a uint16 of 0xFFFF is
   * a marker meaning "a uint32 count follows", which is why the extended form
   * may only be read when the packet actually carries the flag: without it that
   * same 0xFFFF is a legitimate literal count of 65535 children.
   */
  readTagCount(buffer, offset, largeCount) {
    if (offset + 2 > buffer.length) {
      throw new Error("Insufficient data for tag count.");
    }
    const count16 = buffer.readUInt16BE(offset);
    offset += 2;
    if (largeCount && count16 === EC_TAGCOUNT_SENTINEL) {
      if (offset + 4 > buffer.length) {
        throw new Error("Insufficient data for extended tag count.");
      }
      const count32 = buffer.readUInt32BE(offset);
      return { count: count32, newOffset: offset + 4, width: 6 };
    }
    return { count: count16, newOffset: offset, width: 2 };
  }

  /*
   * Recursively parse a tag.
   *
   * A tag's header consists of:
   * - 2 bytes: tag name (where the lowest bit indicates presence of children; the actual tag id is the tag name shifted right by 1)
   * - 1 byte: tag type
   * - 4 bytes: tag payload length (contents length)
   *
   * If the tag has children (lowest bit set), the payload begins with a 2-byte children count,
   * followed by each child (recursively), and then the tag's own value (if any).
   */
  readTag(buffer, offset, largeCount = false) {
    const start = offset;

    if (offset + 7 > buffer.length) {
      throw new Error("Insufficient data for tag header.");
    }
    const rawTagName = buffer.readUInt16BE(offset);
    offset += 2;
    const hasChildren = (rawTagName & 0x0001) !== 0;
    const tagId = rawTagName >> 1;
    const tagIdStr = this.getKeyByValue(EC_TAGS, tagId);
    const tagType = buffer.readUInt8(offset);
    const tagTypeStr = this.getKeyByValue(EC_TAG_TYPES, tagType);
    offset += 1;
    const tagLen = buffer.readUInt32BE(offset);
    offset += 4;

    let children = [];
    let tagValue;

    if (hasChildren) {
      // Read child count - 2 bytes normally, 6 in the sentinel-extended form.
      const counted = this.readTagCount(buffer, offset, largeCount);
      const childCount = counted.count;
      offset = counted.newOffset;
      // Recursively read each child.
      for (let i = 0; i < childCount; i++) {
        const result = this.readTag(buffer, offset, largeCount);
        children.push(result.tag);
        offset = result.newOffset;
      }
      // The tag's own value is what remains of the payload. The count field is
      // not a fixed 2 bytes any more, so take its real width from the read.
      const headerSize = 7 + counted.width; // tag header + children count field
      const consumed = offset - (start + headerSize);
      const valueLength = tagLen - consumed;
      if (valueLength < 0) {
        throw new Error("Invalid tag length: negative value length");
      }
      tagValue = buffer.slice(offset, offset + valueLength);
      offset += valueLength;
    } else {
      tagValue = buffer.slice(offset, offset + tagLen);
      offset += tagLen;
    }

    let humanValue;
    if (tagType === EC_TAG_TYPES.EC_TAGTYPE_CUSTOM) {
      humanValue = undefined;
    } else if (tagType === EC_TAG_TYPES.EC_TAGTYPE_UINT8) {
      humanValue = tagValue.readUInt8(0);
    } else if (tagType === EC_TAG_TYPES.EC_TAGTYPE_UINT16) {
      humanValue = tagValue.readUInt16BE(0);
    } else if (tagType === EC_TAG_TYPES.EC_TAGTYPE_UINT32) {
      humanValue = tagValue.readUInt32BE(0);
    } else if (tagType === EC_TAG_TYPES.EC_TAGTYPE_UINT64) {
      humanValue = tagValue.readBigUInt64BE(0).toString();
    } else if (tagType === EC_TAG_TYPES.EC_TAGTYPE_UINT128) {
      humanValue = tagValue.readBigUInt64BE(0).toString() + tagValue.readBigUInt64BE(8).toString();
    } else if (tagType === EC_TAG_TYPES.EC_TAGTYPE_STRING) {
      humanValue = tagValue.toString('utf8').replace(/\0+$/, '');
    } else if (tagType === EC_TAG_TYPES.EC_TAGTYPE_DOUBLE) {
      humanValue = parseFloat(tagValue.toString('utf8').replace(/\0+$/, ''));
    } else if (tagType === EC_TAG_TYPES.EC_TAGTYPE_HASH16) {
      humanValue = tagValue.toString('hex');
      if (humanValue.length !== 32) console.warn('Warning: HASH16 incorrect length');
    } else if (tagType === EC_TAG_TYPES.EC_TAGTYPE_IPV4) {
      const ipBytes = tagValue.slice(0, 4);
      const portBytes = tagValue.slice(4, 6);
      const ipStr = Array.from(ipBytes).join('.');
      const port = portBytes.readUInt16BE(0);
      humanValue = `${ipStr}:${port}`;
    } else {
       throw new Error("Parsing unsopported tagType 0x" + tagType.toString(16)+ " for tagId " + tagIdStr);
    }

    const tag = {
      tagId,
      tagIdStr,
      tagType,
      tagTypeStr,
      tagLen,
      value: tagValue,
      humanValue: humanValue,
      children
    };

    return { tag, newOffset: offset };
  }

  /**
   * Take the capabilities off an AUTH_OK reply.
   *
   * The daemon advertises optional features as empty EC_TAG_CAN_* tags on this
   * reply and nowhere else, so they have to be read here or lost. Every present
   * tag is recorded, not just the ones this client uses: an opcode a daemon does
   * not know falls through to wxFAIL at the tail of ProcessRequest2, so callers
   * gate on these rather than sending optimistically.
   *
   * Both the set and txFlags are rebuilt rather than merged. A reconnect may
   * land on a daemon that advertises less, and carrying a negotiated flag over
   * to one that never echoed it makes it read a differently sized count field
   * and misparse everything after it.
   *
   * @private
   */
  _recordServerCapabilities(authReply) {
    this.serverCapabilities = new Set(
      (authReply.tags || [])
        .map(tag => this.getKeyByValue(EC_TAGS, tag.tagId))
        .filter(name => name.startsWith('EC_TAG_CAN_'))
    );
    this.txFlags = EC_FLAGS.EC_FLAG_BASE;
    if (this.serverCapabilities.has('EC_TAG_CAN_LARGE_TAG_COUNT')) {
      this.txFlags |= EC_FLAGS.EC_FLAG_LARGE_TAG_COUNT;
    }
  }

  /**
   * Finish an SRP-6a login (aMule 3.3.0 and later).
   *
   * The core has already installed its keys and seals from the salt onward, so
   * unlike the pre-SRP handshake our AUTH_PASSWD is sealed too, not the last
   * packet in clear.
   *
   * @private
   */
  async _finishSrpAuth({ saltResponse, srp, keyPair, clientNonce, tagOf }) {
    const srpB = tagOf(EC_TAGS.EC_TAG_SRP_B);
    const salt = tagOf(EC_TAGS.EC_TAG_SRP_SALT);
    const profile = tagOf(EC_TAGS.EC_TAG_SRP_PROFILE);
    const cipherTag = tagOf(EC_TAGS.EC_TAG_AEAD_CIPHER);
    const serverNonce = tagOf(EC_TAGS.EC_TAG_AEAD_SERVER_NONCE);
    const serverPubKey = tagOf(EC_TAGS.EC_TAG_AEAD_SERVER_PUBKEY);

    // SRP without the sealed channel is not a thing the protocol allows.
    if (!keyPair || !cipherTag || !serverNonce || !serverPubKey) {
      throw new Error("Authentication failed: the core offered SRP without an encrypted channel");
    }
    // Checked before the KDF runs, so an unexpected cost is never allocated.
    if (!profile || !profile.equals(ECSrp.PROFILE)) {
      throw new Error(
        `Authentication failed: unsupported SRP profile ${profile ? profile.toString('hex') : 'none'}`
      );
    }

    const cipher = cipherTag.readUInt8(0);
    const transcript = ECCrypt.buildTranscript(
      ECCrypt.OFFERED_CIPHERS, cipher, clientNonce, serverNonce, keyPair.publicKey, serverPubKey
    );
    this.aead.install({
      shared: ECCrypt.agree(keyPair.privateKey, serverPubKey),
      cipher, clientNonce, serverNonce, transcript
    });
    this.aeadTranscript = transcript;
    // The core is already sealing, so seal from this packet on rather than after it.
    this.aead.txEnabled = true;
    this.srpAuthenticated = true;

    const { M1, M2 } = ECSrp.clientProof({
      a: srp.a, A: srp.A, B: srpB, seed: ECSrp.passwordSeed(this.password),
      salt, credential: ECSrp.CREDENTIAL.PASSWORD, transcript
    });

    const authReply = await this.sendPacket(EC_OPCODES.EC_OP_AUTH_PASSWD, [
      this.createTag(EC_TAGS.EC_TAG_SRP_M1, EC_TAG_TYPES.EC_TAGTYPE_CUSTOM, M1)
    ]);

    if (authReply.opcode !== EC_OPCODES.EC_OP_AUTH_OK) {
      this.aead.reset();
      const reason = authReply.tags?.find(t => t.tagId === EC_TAGS.EC_TAG_STRING)?.humanValue
        || 'unknown reason';
      throw new Error(
        `Authentication failed (opcode: 0x${authReply.opcode.toString(16)}): ${reason}`
      );
    }

    // No command is sent before the core's proof checks out: without this an
    // intermediary could run its own exchange with us and relay ours onward.
    const gotM2 = authReply.tags?.find(t => t.tagId === EC_TAGS.EC_TAG_SRP_M2)?.value;
    if (!ECCrypt.constantTimeEquals(gotM2, M2)) {
      this.aead.reset();
      throw new Error("Authentication failed: the core's SRP proof did not match");
    }
    this.aead.rxStrict = true;

    this._recordServerCapabilities(authReply);
    if (DEBUG) {
      console.log("[ECProtocol] SRP login over", this.aead.name,
        "| capabilities:", [...this.serverCapabilities]);
    }
  }

  /*
   * Authentication flow.
   */
  async authenticate() {
    if(DEBUG) console.log("[ECProtocol] Authenticating...");
    
    // Step 1: Build and send the AUTH_REQ packet.
    const clientNameTag = this.createTag(
      EC_TAGS.EC_TAG_CLIENT_NAME,
      EC_TAG_TYPES.EC_TAGTYPE_STRING,
      CLIENT_NAME
    );
    const clientVerTag = this.createTag(
      EC_TAGS.EC_TAG_CLIENT_VERSION,
      EC_TAG_TYPES.EC_TAGTYPE_STRING,
      CLIENT_VERSION
    );
    const protocolVerTag = this.createTag(
      EC_TAGS.EC_TAG_PROTOCOL_VERSION,
      EC_TAG_TYPES.EC_TAGTYPE_UINT16,
      PROTOCOL_VERSION.EC_CURRENT_PROTOCOL_VERSION
    );

    // Capabilities we offer. The daemon only acts on one if it echoes it back
    // in AUTH_OK, and a daemon that does not know a tag simply never looks it
    // up, so offering costs nothing against an old core, 2.3.3 included, and
    // every behaviour below stays gated on the echo rather than on the offer.
    const offeredCapabilities = this.offeredCapabilities.map(name =>
      this.createTag(EC_TAGS[name], EC_TAG_TYPES.EC_TAGTYPE_UINT8, 0)
    );

    // Transport encryption. The cipher list, a 32-byte nonce and an ephemeral
    // X25519 public key all travel together: a core reads an offer without a
    // usable key as tampering and refuses the login rather than weakening.
    this.srpAuthenticated = null;
    this.aead.reset();
    let aeadOffer = [];
    let keyPair = null;
    let clientNonce = null;
    if (this.encryption !== 'off') {
      keyPair = ECCrypt.generateKeyPair();
      clientNonce = crypto.randomBytes(ECCrypt.NONCE_TAG_LEN);
      const raw = (tagId, buf) => this.createTag(tagId, EC_TAG_TYPES.EC_TAGTYPE_CUSTOM, buf);
      aeadOffer = [
        raw(EC_TAGS.EC_TAG_CAN_AEAD, Buffer.from(ECCrypt.OFFERED_CIPHERS)),
        raw(EC_TAGS.EC_TAG_AEAD_CLIENT_NONCE, clientNonce),
        raw(EC_TAGS.EC_TAG_AEAD_CLIENT_PUBKEY, keyPair.publicKey)
      ];
    }

    // SRP. A costs one exponentiation, a few milliseconds, and an old core
    // ignores a tag it does not know, so it goes out before we know which kind
    // of core this is. The KDF is not run until the salt arrives.
    const srp = ECSrp.createClientSession();
    const srpOffer = [
      this.createTag(EC_TAGS.EC_TAG_SRP_A, EC_TAG_TYPES.EC_TAGTYPE_CUSTOM, ECSrp.pad(srp.A)),
      this.createTag(EC_TAGS.EC_TAG_SRP_CREDENTIAL, EC_TAG_TYPES.EC_TAGTYPE_CUSTOM,
        Buffer.from([ECSrp.CREDENTIAL.PASSWORD]))
    ];

    const saltResponse = await this.sendPacket(EC_OPCODES.EC_OP_AUTH_REQ, [
      clientNameTag,
      clientVerTag,
      protocolVerTag,
      ...offeredCapabilities,
      ...aeadOffer,
      ...srpOffer,
    ]);

    // Step 2: Make sure we received the salt.
    if (saltResponse.opcode !== EC_OPCODES.EC_OP_AUTH_SALT) {
      const reason = saltResponse.tags?.[0]?.humanValue || 'unknown reason';
      throw new Error(
        `Authentication failed at salt exchange (opcode: 0x${saltResponse.opcode.toString(16)}): ${reason}`
      );
    }
    const tagOf = (tagId) => saltResponse.tags.find(t => t.tagId === tagId)?.value;

    // Which handshake the core speaks. The reply is the only signal: AUTH_REQ is
    // the first message, so there is nothing to ask beforehand.
    const srpB = tagOf(EC_TAGS.EC_TAG_SRP_B);
    if (srpB) {
      return this._finishSrpAuth({ saltResponse, srp, keyPair, clientNonce, tagOf });
    }

    // No SRP. Either a core older than 3.3.0, or someone stripped the tags.
    this.srpAuthenticated = false;
    if (!this.legacyAuthPermitted()) {
      throw new Error(
        "Authentication failed: this core does not offer SRP, and the pre-SRP password " +
        "challenge is offline-crackable by whoever chose the salt. Pass " +
        `allowLegacyAuth: ['${this.host}'] to permit it for this host.`
      );
    }

    // By tag id, not position: with encryption negotiated the cipher, nonce and
    // public key come first and the salt is no longer tags[0].
    const saltTag = saltResponse.tags.find(t => t.tagId === EC_TAGS.EC_TAG_PASSWD_SALT);
    if (!saltTag) {
      throw new Error("Authentication failed: the salt reply carried no EC_TAG_PASSWD_SALT");
    }
    // aMule formats the salt as %lX (uppercase hex, no leading zeros) from a uint64.
    // We must match: read as BigInt, convert to uppercase hex without leading zeros.
    const saltValue = saltTag.value.readBigUInt64BE(0);
    const hexSalt = saltValue.toString(16).toUpperCase();
    //console.log("Received salt:", hexSalt);

    // Step 3: Compute the password hash.
    const hashedSalt = crypto.createHash("md5").update(hexSalt).digest("hex");
    const hashedPass = crypto.createHash("md5")
      .update(this.password)
      .digest("hex");
    const passwdHash = crypto.createHash("md5")
      .update(hashedPass + hashedSalt)
      .digest("hex");
    //console.log("Computed password hash:", passwdHash);

    // Step 3b: install the keys if the core answered the offer, so AUTH_PASSWD
    // onwards is sealed. The credential for the confirmation is the MD5 hex
    // digest of the password, lowercased, as ASCII, the same value the core
    // keeps in ECPassword.
    const tagValue = (tagId) => saltResponse.tags.find(t => t.tagId === tagId)?.value;
    const cipherTag = tagValue(EC_TAGS.EC_TAG_AEAD_CIPHER);
    const serverNonce = tagValue(EC_TAGS.EC_TAG_AEAD_SERVER_NONCE);
    const serverPubKey = tagValue(EC_TAGS.EC_TAG_AEAD_SERVER_PUBKEY);
    let credential = null;

    if (keyPair && cipherTag && serverNonce && serverPubKey) {
      const cipher = cipherTag.readUInt8(0);
      const transcript = ECCrypt.buildTranscript(
        ECCrypt.OFFERED_CIPHERS, cipher, clientNonce, serverNonce,
        keyPair.publicKey, serverPubKey
      );
      this.aead.install({
        shared: ECCrypt.agree(keyPair.privateKey, serverPubKey),
        cipher, clientNonce, serverNonce, transcript
      });
      this.aeadTranscript = transcript;
      // The core keys the confirmation from its stored ECPassword, lowercased:
      // the MD5 hex digest of the password, which is what hashedPass holds.
      credential = Buffer.from(hashedPass.toLowerCase(), "ascii");
      // AUTH_PASSWD is the last packet that leaves in clear.
      this.aead.armAfterNextWrite();
      if (DEBUG) console.log(`[ECProtocol] Encrypted channel: ${this.aead.name}`);
    } else if (this.encryption === 'require') {
      // Only reachable on the permitted legacy path; SRP always encrypts. A
      // 2.3.3 core cannot encrypt at all, so an exempt peer is allowed through.
      throw new Error("Authentication failed: the core did not negotiate an encrypted channel");
    }

    // Step 4: Send the AUTH_PASSWD packet.
    const passwdTag = this.createTag(
      EC_TAGS.EC_TAG_PASSWD_HASH,
      EC_TAG_TYPES.EC_TAGTYPE_HASH16,
      passwdHash
    );
    const passwdTags = [passwdTag];
    if (this.aead.ready) {
      passwdTags.push(this.createTag(
        EC_TAGS.EC_TAG_AEAD_CLIENT_CONFIRM,
        EC_TAG_TYPES.EC_TAGTYPE_CUSTOM,
        ECCrypt.confirmTag(credential, this.aeadTranscript, "ec-confirm-client")
      ));
    }

    const authReply = await this.sendPacket(EC_OPCODES.EC_OP_AUTH_PASSWD, passwdTags);

    // Step 5: Check the server's response.
    if (authReply.opcode === EC_OPCODES.EC_OP_AUTH_OK) {
      this._recordServerCapabilities(authReply);

      // Check the core's half of the confirmation before trusting the session.
      // Without this an intermediary that holds the credential could run its own
      // key exchange with us and relay ours to the core.
      if (this.aead.ready) {
        const got = (authReply.tags || [])
          .find(t => t.tagId === EC_TAGS.EC_TAG_AEAD_SERVER_CONFIRM)?.value;
        const want = ECCrypt.confirmTag(credential, this.aeadTranscript, "ec-confirm-server");
        if (!ECCrypt.constantTimeEquals(got, want)) {
          this.aead.reset();
          throw new Error("Authentication failed: the core's key confirmation did not match");
        }
        this.aead.rxStrict = true;
      }

      if(DEBUG) console.log("Authentication successful, capabilities:", [...this.serverCapabilities], "txFlags:", this.txFlags, "cipher:", this.aead.name || 'none');
    } else {
      const reason = authReply.tags?.[0]?.humanValue || 'unknown reason';
      throw new Error(
        `Authentication failed (opcode: 0x${authReply.opcode.toString(16)}): ${reason}`
      );
    }
  }

}

module.exports = ECProtocol;
