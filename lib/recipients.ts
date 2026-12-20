import { bech32 } from "@scure/base"
import { hkdf, extract, expand } from "@noble/hashes/hkdf.js"
import { sha256 } from "@noble/hashes/sha2.js"
import { scrypt } from "@noble/hashes/scrypt.js"
import { chacha20poly1305 } from "@noble/ciphers/chacha.js"
import { ml_kem768_p256, ml_kem768_x25519 } from "@noble/post-quantum/hybrid.js"
import { p256 } from "@noble/curves/nist.js"
import { randomBytes } from "@noble/hashes/utils.js"
import { base64nopad } from "@scure/base"
import * as x25519 from "./x25519.js"
import { Stanza } from "./format.js"
import { type Identity, type Recipient } from "./index.js"

/**
 * Generate a new native age identity.
 *
 * Currently, this returns a post-quantum hybrid identity, like
 * {@link generateHybridIdentity}. To generate a legacy X25519 identity, use
 * {@link generateX25519Identity}.
 *
 * @returns A promise that resolves to the new identity, a string starting with
 * `AGE-SECRET-KEY-PQ-1...`. Use {@link identityToRecipient} to produce the
 * corresponding recipient.
 */
export function generateIdentity(): Promise<string> {
    return generateHybridIdentity()
}

/**
 * Generate a new X25519 native age identity.
 *
 * @deprecated X25519 keys are not post-quantum. Use {@link generateIdentity}.
 * See {@link https://age-encryption.org/pq-warning} for more details.
 *
 * @returns A promise that resolves to the new identity, a string starting with
 * `AGE-SECRET-KEY-1...`. Use {@link identityToRecipient} to produce the
 * corresponding recipient.
 */
export function generateX25519Identity(): Promise<string> {
    const scalar = randomBytes(32)
    const identity = bech32.encodeFromBytes("AGE-SECRET-KEY-", scalar).toUpperCase()
    return Promise.resolve(identity)
}

/**
 * Generate a new post-quantum hybrid native age identity.
 *
 * @returns A promise that resolves to the new identity, a string starting with
 * `AGE-SECRET-KEY-PQ-1...`. Use {@link identityToRecipient} to produce the
 * corresponding recipient.
 */
export function generateHybridIdentity(): Promise<string> {
    const scalar = randomBytes(32)
    const identity = bech32.encodeFromBytes("AGE-SECRET-KEY-PQ-", scalar).toUpperCase()
    return Promise.resolve(identity)
}

/**
 * Convert an age identity to a recipient.
 *
 * @param identity - An age identity, a string starting with
 * `AGE-SECRET-KEY-PQ-1...` or `AGE-SECRET-KEY-1...` or an X25519 private
 * {@link https://developer.mozilla.org/en-US/docs/Web/API/CryptoKey | CryptoKey}
 * object.
 *
 * @returns A promise that resolves to the corresponding recipient, a string
 * starting with `age1...`.
 *
 * @see {@link generateIdentity}
 * @see {@link Decrypter.addIdentity}
 */
export async function identityToRecipient(identity: string | CryptoKey): Promise<string> {
    let scalar: Uint8Array | CryptoKey
    if (isCryptoKey(identity)) {
        scalar = identity
    } else if (identity.startsWith("AGE-SECRET-KEY-PQ-1")) {
        const res = decodeBech32(identity)
        if (res.prefix.toUpperCase() !== "AGE-SECRET-KEY-PQ-" ||
            res.bytes.length !== 32) { throw Error("invalid identity") }
        const recipient = ml_kem768_x25519.getPublicKey(res.bytes)
        // Use encode directly to disable the 90 character bech32 limit.
        return bech32.encode("age1pq", bech32.toWords(recipient), false)
    } else {
        const res = decodeBech32(identity)
        if (!identity.startsWith("AGE-SECRET-KEY-1") ||
            res.prefix.toUpperCase() !== "AGE-SECRET-KEY-" ||
            res.bytes.length !== 32) { throw Error("invalid identity") }
        scalar = res.bytes
    }
    const recipient = await x25519.scalarMultBase(scalar)
    return bech32.encodeFromBytes("age", recipient)
}

export class HybridRecipient implements Recipient {
    private recipient: Uint8Array

    constructor(s: string) {
        const { prefix, bytes } = decodeBech32(s)
        if (!s.startsWith("age1pq1") ||
            prefix.toLowerCase() !== "age1pq" ||
            bytes.length !== 1216) { throw Error("invalid recipient") }
        this.recipient = bytes
    }

    wrapFileKey(fileKey: Uint8Array): Stanza[] {
        const { cipherText: encapsulatedKey, sharedSecret } = ml_kem768_x25519.encapsulate(this.recipient)
        const label = new TextEncoder().encode("age-encryption.org/mlkem768x25519")
        const { key, nonce } = hpkeContext(hpkeMLKEM768X25519, sharedSecret, label)
        const ciphertext = chacha20poly1305(key, nonce).encrypt(fileKey)
        return [new Stanza(["mlkem768x25519", base64nopad.encode(encapsulatedKey)], ciphertext)]
    }
}

export class HybridIdentity implements Identity {
    private identity: Uint8Array

    constructor(s: string) {
        const res = decodeBech32(s)
        if (!s.startsWith("AGE-SECRET-KEY-PQ-1") ||
            res.prefix.toUpperCase() !== "AGE-SECRET-KEY-PQ-" ||
            res.bytes.length !== 32) { throw Error("invalid identity") }
        this.identity = res.bytes
    }

    unwrapFileKey(stanzas: Stanza[]): Uint8Array | null {
        for (const s of stanzas) {
            if (s.args.length < 1 || s.args[0] !== "mlkem768x25519") {
                continue
            }
            if (s.args.length !== 2) {
                throw Error("invalid mlkem768x25519 stanza")
            }
            const share = base64nopad.decode(s.args[1])
            if (share.length !== 1120) {
                throw Error("invalid mlkem768x25519 stanza")
            }
            if (s.body.length !== 32) {
                throw Error("invalid mlkem768x25519 stanza")
            }

            const sharedSecret = ml_kem768_x25519.decapsulate(share, this.identity)
            const label = new TextEncoder().encode("age-encryption.org/mlkem768x25519")
            const { key, nonce } = hpkeContext(hpkeMLKEM768X25519, sharedSecret, label)
            try {
                return chacha20poly1305(key, nonce).decrypt(s.body)
            } catch {
                continue
            }
        }
        return null
    }
}

const hpkeMLKEM768X25519 = 0x647a
const hpkeMLKEM768P256 = 0x0050
const hpkeDHKEMP256 = 0x0010

export function hpkeContext(kemID: number, sharedSecret: Uint8Array, info: Uint8Array): { key: Uint8Array; nonce: Uint8Array } {
    const suiteID = hpkeSuiteID(kemID)
    const pskIDHash = hpkeLabeledExtract(suiteID, undefined, "psk_id_hash", new Uint8Array(0))
    const infoHash = hpkeLabeledExtract(suiteID, undefined, "info_hash", info)
    const ksContext = new Uint8Array(1 + pskIDHash.length + infoHash.length)
    ksContext[0] = 0x00 // mode_base
    ksContext.set(pskIDHash, 1)
    ksContext.set(infoHash, 1 + pskIDHash.length)
    const secret = hpkeLabeledExtract(suiteID, sharedSecret, "secret", new Uint8Array(0))
    const key = hpkeLabeledExpand(suiteID, secret, "key", ksContext, 32)
    const nonce = hpkeLabeledExpand(suiteID, secret, "base_nonce", ksContext, 12)
    return { key, nonce }
}

function hpkeSuiteID(kemID: number): Uint8Array {
    const suiteID = new Uint8Array(10)
    suiteID.set(new TextEncoder().encode("HPKE"), 0)
    suiteID[4] = (kemID >> 8) & 0xff
    suiteID[5] = kemID & 0xff
    // KDF ID for HKDF-SHA256 is 0x0001
    suiteID[6] = 0x00
    suiteID[7] = 0x01
    // AEAD ID for ChaCha20Poly1305 is 0x0003
    suiteID[8] = 0x00
    suiteID[9] = 0x03
    return suiteID
}

export function hpkeLabeledExtract(suiteID: Uint8Array, salt: Uint8Array | undefined, label: string, ikm: Uint8Array): Uint8Array {
    const labeledIKM = new Uint8Array(7 + suiteID.length + label.length + ikm.length)
    let offset = 0
    labeledIKM.set(new TextEncoder().encode("HPKE-v1"), offset)
    offset += "HPKE-v1".length
    labeledIKM.set(suiteID, offset)
    offset += suiteID.length
    labeledIKM.set(new TextEncoder().encode(label), offset)
    offset += label.length
    labeledIKM.set(ikm, offset)
    return extract(sha256, labeledIKM, salt)
}

export function hpkeLabeledExpand(suiteID: Uint8Array, prk: Uint8Array, label: string, info: Uint8Array, length: number): Uint8Array {
    const labeledInfo = new Uint8Array(2 + 7 + suiteID.length + label.length + info.length)
    let offset = 0
    labeledInfo[offset] = (length >> 8) & 0xff
    labeledInfo[offset + 1] = length & 0xff
    offset += 2
    labeledInfo.set(new TextEncoder().encode("HPKE-v1"), offset)
    offset += "HPKE-v1".length
    labeledInfo.set(suiteID, offset)
    offset += suiteID.length
    labeledInfo.set(new TextEncoder().encode(label), offset)
    offset += label.length
    labeledInfo.set(info, offset)
    return expand(sha256, prk, labeledInfo, length)
}

function hpkeDHKEMP256Encapsulate(recipient: Uint8Array): { encapsulatedKey: Uint8Array; sharedSecret: Uint8Array } {
    if (recipient.length !== p256.lengths.publicKeyUncompressed) {
        recipient = p256.Point.fromBytes(recipient).toBytes(false)
    }
    const ephemeral = p256.utils.randomSecretKey()
    const encapsulatedKey = p256.getPublicKey(ephemeral, false)
    const ss = p256.getSharedSecret(ephemeral, recipient, true).subarray(1)
    const kemContext = new Uint8Array(encapsulatedKey.length + recipient.length)
    kemContext.set(encapsulatedKey, 0)
    kemContext.set(recipient, encapsulatedKey.length)
    const suiteID = new Uint8Array(5)
    suiteID.set(new TextEncoder().encode("KEM"), 0)
    suiteID[3] = hpkeDHKEMP256 >> 8
    suiteID[4] = hpkeDHKEMP256 & 0xff
    const eaePRK = hpkeLabeledExtract(suiteID, undefined, "eae_prk", ss)
    const sharedSecret = hpkeLabeledExpand(suiteID, eaePRK, "shared_secret", kemContext, 32)
    return { encapsulatedKey, sharedSecret }
}

// Computes the 4-byte tag for p256tagv2 and mlkem768p256tagv2 stanzas over the
// raw Bech32 recipient bytes.
export function tagV2(label: Uint8Array, encapsulatedKey: Uint8Array, recipient: Uint8Array): Uint8Array {
    const recipientHash = sha256(recipient)
    const ikm = new Uint8Array(encapsulatedKey.length + recipientHash.length)
    ikm.set(encapsulatedKey, 0)
    ikm.set(recipientHash, encapsulatedKey.length)
    return extract(sha256, ikm, label).subarray(0, 4)
}

export class TagRecipient implements Recipient {
    private recipient: Uint8Array

    constructor(s: string) {
        const res = decodeBech32(s)
        if (!s.startsWith("age1tag1") ||
            res.prefix.toLowerCase() !== "age1tag" ||
            res.bytes.length !== 33) { throw Error("invalid recipient") }
        this.recipient = res.bytes
    }

    wrapFileKey(fileKey: Uint8Array): Stanza[] {
        const { encapsulatedKey, sharedSecret } = hpkeDHKEMP256Encapsulate(this.recipient)
        const label = new TextEncoder().encode("age-encryption.org/p256tagv2")
        const tag = tagV2(label, encapsulatedKey, this.recipient)
        const { key, nonce } = hpkeContext(hpkeDHKEMP256, sharedSecret, label)
        const ciphertext = chacha20poly1305(key, nonce).encrypt(fileKey)
        return [new Stanza(["p256tagv2", base64nopad.encode(tag), base64nopad.encode(encapsulatedKey)], ciphertext)]
    }
}

export class HybridTagRecipient implements Recipient {
    private recipient: Uint8Array

    constructor(s: string) {
        const { prefix, bytes } = decodeBech32(s)
        if (!s.startsWith("age1tagpq1") ||
            prefix.toLowerCase() !== "age1tagpq" ||
            bytes.length !== 1249) { throw Error("invalid recipient") }
        this.recipient = bytes
    }

    wrapFileKey(fileKey: Uint8Array): Stanza[] {
        const { cipherText: encapsulatedKey, sharedSecret } = ml_kem768_p256.encapsulate(this.recipient)
        const label = new TextEncoder().encode("age-encryption.org/mlkem768p256tagv2")
        const tag = tagV2(label, encapsulatedKey, this.recipient)
        const { key, nonce } = hpkeContext(hpkeMLKEM768P256, sharedSecret, label)
        const ciphertext = chacha20poly1305(key, nonce).encrypt(fileKey)
        return [new Stanza(["mlkem768p256tagv2", base64nopad.encode(tag), base64nopad.encode(encapsulatedKey)], ciphertext)]
    }
}

export class X25519Recipient implements Recipient {
    private recipient: Uint8Array

    constructor(s: string) {
        const res = decodeBech32(s)
        if (!s.startsWith("age1") ||
            res.prefix.toLowerCase() !== "age" ||
            res.bytes.length !== 32) { throw Error("invalid recipient") }
        this.recipient = res.bytes
    }

    async wrapFileKey(fileKey: Uint8Array): Promise<Stanza[]> {
        const ephemeral = randomBytes(32)
        const share = await x25519.scalarMultBase(ephemeral)
        const secret = await x25519.scalarMult(ephemeral, this.recipient)

        const salt = new Uint8Array(share.length + this.recipient.length)
        salt.set(share)
        salt.set(this.recipient, share.length)

        const label = new TextEncoder().encode("age-encryption.org/v1/X25519")
        const key = hkdf(sha256, secret, salt, label, 32)
        return [new Stanza(["X25519", base64nopad.encode(share)], encryptFileKey(fileKey, key))]
    }
}

export class X25519Identity implements Identity {
    private identity: Uint8Array | CryptoKey
    private recipient: Promise<Uint8Array>

    constructor(s: string | CryptoKey) {
        if (isCryptoKey(s)) {
            this.identity = s
            this.recipient = x25519.scalarMultBase(s)
            return
        }
        const res = decodeBech32(s)
        if (!s.startsWith("AGE-SECRET-KEY-1") ||
            res.prefix.toUpperCase() !== "AGE-SECRET-KEY-" ||
            res.bytes.length !== 32) { throw Error("invalid identity") }
        this.identity = res.bytes
        this.recipient = x25519.scalarMultBase(res.bytes)
    }

    async unwrapFileKey(stanzas: Stanza[]): Promise<Uint8Array | null> {
        for (const s of stanzas) {
            if (s.args.length < 1 || s.args[0] !== "X25519") {
                continue
            }
            if (s.args.length !== 2) {
                throw Error("invalid X25519 stanza")
            }
            const share = base64nopad.decode(s.args[1])
            if (share.length !== 32) {
                throw Error("invalid X25519 stanza")
            }

            const secret = await x25519.scalarMult(this.identity, share)

            const recipient = await this.recipient
            const salt = new Uint8Array(share.length + recipient.length)
            salt.set(share)
            salt.set(recipient, share.length)

            const label = new TextEncoder().encode("age-encryption.org/v1/X25519")
            const key = hkdf(sha256, secret, salt, label, 32)
            const fileKey = decryptFileKey(s.body, key)
            if (fileKey !== null) return fileKey
        }
        return null
    }
}

export class ScryptRecipient implements Recipient {
    private passphrase: string
    private logN: number

    constructor(passphrase: string, logN: number) {
        this.passphrase = passphrase
        this.logN = logN
    }

    wrapFileKey(fileKey: Uint8Array): Stanza[] {
        const salt = randomBytes(16)
        const label = "age-encryption.org/v1/scrypt"
        const labelAndSalt = new Uint8Array(label.length + 16)
        labelAndSalt.set(new TextEncoder().encode(label))
        labelAndSalt.set(salt, label.length)

        const key = scrypt(this.passphrase, labelAndSalt, { N: 2 ** this.logN, r: 8, p: 1, dkLen: 32 })
        return [new Stanza(["scrypt", base64nopad.encode(salt), this.logN.toString()], encryptFileKey(fileKey, key))]
    }
}

export class ScryptIdentity implements Identity {
    private passphrase: string

    constructor(passphrase: string) {
        this.passphrase = passphrase
    }

    unwrapFileKey(stanzas: Stanza[]): Uint8Array | null {
        for (const s of stanzas) {
            if (s.args.length < 1 || s.args[0] !== "scrypt") {
                continue
            }
            if (stanzas.length !== 1) {
                throw Error("scrypt recipient is not the only one in the header")
            }
            if (s.args.length !== 3) {
                throw Error("invalid scrypt stanza")
            }
            if (!/^[1-9][0-9]*$/.test(s.args[2])) {
                throw Error("invalid scrypt stanza")
            }
            const salt = base64nopad.decode(s.args[1])
            if (salt.length !== 16) {
                throw Error("invalid scrypt stanza")
            }

            const logN = Number(s.args[2])
            if (logN > 20) {
                throw Error("scrypt work factor is too high")
            }

            const label = "age-encryption.org/v1/scrypt"
            const labelAndSalt = new Uint8Array(label.length + 16)
            labelAndSalt.set(new TextEncoder().encode(label))
            labelAndSalt.set(salt, label.length)

            const key = scrypt(this.passphrase, labelAndSalt, { N: 2 ** logN, r: 8, p: 1, dkLen: 32 })
            const fileKey = decryptFileKey(s.body, key)
            if (fileKey !== null) return fileKey
        }
        return null
    }
}

export function encryptFileKey(fileKey: Uint8Array, key: Uint8Array): Uint8Array {
    const nonce = new Uint8Array(12)
    return chacha20poly1305(key, nonce).encrypt(fileKey)
}

export function decryptFileKey(body: Uint8Array, key: Uint8Array): Uint8Array | null {
    if (body.length !== 32) {
        throw Error("invalid stanza")
    }
    const nonce = new Uint8Array(12)
    try {
        return chacha20poly1305(key, nonce).decrypt(body)
    } catch {
        return null
    }
}

export function decodeBech32(s: string): { prefix: string, bytes: Uint8Array } {
    // Reject non-ASCII before decoding: @scure/base uses toLowerCase/toUpperCase,
    // which folds characters like U+212A (Kelvin sign) into valid Bech32 letters.
    if (!/^[\x21-\x7e]+$/.test(s)) {
        throw Error("invalid Bech32 string")
    }
    try {
        // Pass false to disable the 90-character Bech32 length limit.
        const { prefix, words } = bech32.decode(s as `${string}1${string}`, false)
        return { prefix, bytes: bech32.fromWords(words) }
    } catch {
        // Avoid leaking malformed private keys from @scure/base error messages.
        throw Error("invalid Bech32 string")
    }
}

function isCryptoKey(key: unknown): key is CryptoKey {
    return typeof CryptoKey !== "undefined" && key instanceof CryptoKey
}
