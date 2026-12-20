import { describe, it, assert, onTestFinished, expect } from "vitest"
import { Decrypter, Encrypter, generateIdentity, identityToRecipient, Stanza, type Recipient } from "../lib/index.js"
import { generateHybridIdentity, generateX25519Identity } from "../lib/recipients.js"
import { forceWebCryptoOff, webCryptoFallback } from "../lib/x25519.js"
import { randomBytesStream, readAll } from "../lib/io.js"
import { base64nopad, bech32 } from "@scure/base"
import { sha256 } from "@noble/hashes/sha2.js"
import { ml_kem768_p256 } from "@noble/post-quantum/hybrid.js"

describe("AgeDecrypter", function () {
    it("should decrypt a file with the right passphrase", async function () {
        const d = new Decrypter()
        d.addPassphrase("light-original-energy-average-wish-blind-vendor-pencil-illness-scorpion")
        const file = base64nopad.decode("YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IHNjcnlwdCB4Y2lkcXJQdmwwZzRROEZ5eXU4dHNnIDgKNnM2Ylp2Vlg2b0NBSVp2QkxCZEhJbEJrYUcreWRIZHVHWVpBaUJkUy9ZMAotLS0gZ280TkNGT05VTDEwZW5WRjVPMnkxem05eWQwdkM0S09hSU1nV05aYW5QSQom4WH7RYXsjlDm3HNKCe9gY2IfCjTY/2t6PF4bzUkeWZWkE7kd")
        assert.equal(await d.decrypt(file, "text"), "test\n")
    })
    it("should decrypt a file with the right identity", async function () {
        const d = new Decrypter()
        d.addIdentity("AGE-SECRET-KEY-1L27NYJDYRNDSCCELNZE8C6JTSH22TLQJVPGD7289KDLMZA5HWN6SZPEHGF")
        const file = base64nopad.decode("YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IFgyNTUxOSBOb280UHUyVWZwTllzY3Z5OU1tTjlscHV1Smt4Nng0MEZkdGZoQzd1dVFZCmk0VUNvVmoxbEhHalV0bVR2MHFyRGl0YzNtMXdoY1oyVUtvWDU3MUQwR1EKLS0tIGJ1RTZSYmR6ZlNHSk5tSGl3U2hqR1FFUDF4eEdjSGZtbXlYQUN4SnM4RDAKyqdZXpg65sTtmakjxLONtEgaSwXeS8t+7jAWvlleVEFO4/9QIQ")
        assert.equal(await d.decrypt(file, "text"), "test\n")
    })
    it("should decrypt a detached header with the right identity", async function () {
        const d = new Decrypter()
        d.addIdentity("AGE-SECRET-KEY-1L27NYJDYRNDSCCELNZE8C6JTSH22TLQJVPGD7289KDLMZA5HWN6SZPEHGF")
        const file = base64nopad.decode("YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IFgyNTUxOSBOb280UHUyVWZwTllzY3Z5OU1tTjlscHV1Smt4Nng0MEZkdGZoQzd1dVFZCmk0VUNvVmoxbEhHalV0bVR2MHFyRGl0YzNtMXdoY1oyVUtvWDU3MUQwR1EKLS0tIGJ1RTZSYmR6ZlNHSk5tSGl3U2hqR1FFUDF4eEdjSGZtbXlYQUN4SnM4RDAK")
        const expected = base64nopad.decode("QEXcQCDq9Zzp2lj+S7omjA")
        assert.deepEqual(await d.decryptHeader(file), expected)
    })
})

describe("key generation", function () {
    it("should encrypt and decrypt a file", async function () {
        const identity = await generateIdentity()
        const recipient = await identityToRecipient(identity)

        assert.match(identity, /^AGE-SECRET-KEY-PQ-1/)
        assert.match(recipient, /^age1pq1/)

        const e = new Encrypter()
        e.addRecipient(recipient)
        const file = await e.encrypt("age")

        const d = new Decrypter()
        d.addIdentity(identity)
        const out = await d.decrypt(file, "text")

        assert.equal(out, "age")
    })
    it("should encrypt and decrypt a file with X25519 identity", async function () {
        // eslint-disable-next-line @typescript-eslint/no-deprecated
        const identity = await generateX25519Identity()
        const recipient = await identityToRecipient(identity)

        assert.match(identity, /^AGE-SECRET-KEY-1/)
        assert.match(recipient, /^age1/)
        assert.notMatch(recipient, /^age1pq1/)

        const e = new Encrypter()
        e.addRecipient(recipient)
        const file = await e.encrypt("age")

        const d = new Decrypter()
        d.addIdentity(identity)
        const out = await d.decrypt(file, "text")

        assert.equal(out, "age")
    })
    it("should encrypt and decrypt a file with hybrid identity", async function () {
        const identity = await generateHybridIdentity()
        const recipient = await identityToRecipient(identity)

        assert.match(identity, /^AGE-SECRET-KEY-PQ-1/)
        assert.match(recipient, /^age1pq1/)
        assert.ok(recipient.length > 90)

        const e = new Encrypter()
        e.addRecipient(recipient)
        const file = await e.encrypt("age")

        const d = new Decrypter()
        d.addIdentity(identity)
        const out = await d.decrypt(file, "text")

        assert.equal(out, "age")
    })
})

describe("AgeEncrypter", function () {
    it("should encrypt (and decrypt) a file with a passphrase", async function () {
        const e = new Encrypter()
        e.setScryptWorkFactor(12)
        e.setPassphrase("light-original-energy-average-wish-blind-vendor-pencil-illness-scorpion")
        const file = await e.encrypt("age")

        const d = new Decrypter()
        d.addPassphrase("light-original-energy-average-wish-blind-vendor-pencil-illness-scorpion")
        const out = await d.decrypt(file, "text")

        assert.deepEqual(out, "age")
    })
    it("should encrypt (and decrypt) a file with a recipient", async function () {
        const e = new Encrypter()
        e.addRecipient("age1tgyuvdlmpejqsdf847hevurz9szk7vf3j7ytfyqecgzvphvu2d8qrtaxl6")
        const file = await e.encrypt("age")

        const d = new Decrypter()
        d.addIdentity("AGE-SECRET-KEY-1RKH0DGHQ0FU6VLXX2VW6Y3W2TKK7KR4J36N9SNDXK75JHCJ3N6JQNZJF5J")
        const out = await d.decrypt(file, "text")

        assert.deepEqual(out, "age")
    })
    it("should encrypt (and decrypt) a file with multiple recipients", async function () {
        const e = new Encrypter()
        e.addRecipient("age12wv74vxhhp9kg29j2wzm50c9p4urn7py0t4tzdgz6m0pcqjzmu9qqpzjqn")
        e.addRecipient("age1tgyuvdlmpejqsdf847hevurz9szk7vf3j7ytfyqecgzvphvu2d8qrtaxl6")
        const file = await e.encrypt("age")

        const d = new Decrypter()
        d.addIdentity("AGE-SECRET-KEY-1RKH0DGHQ0FU6VLXX2VW6Y3W2TKK7KR4J36N9SNDXK75JHCJ3N6JQNZJF5J")
        const out = await d.decrypt(file, "text")

        assert.deepEqual(out, "age")
    })
    it("should encrypt (and decrypt) a file with a CryptoKey", async function (context) {
        const keyPair = await webCryptoFallback(async () => {
            return await crypto.subtle.generateKey({ name: "X25519" }, false, ["deriveBits"])
        }, () => { return null })
        if (keyPair === null) {
            context.skip()
            return
        }
        if (keyPair instanceof CryptoKey) throw new Error("expected a CryptoKeyPair")
        const identity = keyPair.privateKey
        const recipient = await identityToRecipient(identity)

        const e = new Encrypter()
        e.addRecipient(recipient)
        const file = await e.encrypt("age")

        const d = new Decrypter()
        d.addIdentity(identity)
        const out = await d.decrypt(file, "text")

        assert.deepEqual(out, "age")
    })
    it("should encrypt (and decrypt) a file without Web Crypto", async function () {
        forceWebCryptoOff(true)
        onTestFinished(() => { forceWebCryptoOff(false) })

        const e = new Encrypter()
        e.addRecipient("age1tgyuvdlmpejqsdf847hevurz9szk7vf3j7ytfyqecgzvphvu2d8qrtaxl6")
        const file = await e.encrypt("age")

        const d = new Decrypter()
        d.addIdentity("AGE-SECRET-KEY-1RKH0DGHQ0FU6VLXX2VW6Y3W2TKK7KR4J36N9SNDXK75JHCJ3N6JQNZJF5J")
        const out = await d.decrypt(file, "text")

        assert.deepEqual(out, "age")
    })
    it.for([
        [0, 1], [1, 1],
        [65536 - 1, 100],
        [65536 - 1, 128],
        [65536, 100],
        [65536, 128],
        [65536 + 1, 100],
        [65536 + 1, 128],
        [65536 * 2 - 1, 100],
        [65536 * 2 - 1, 128],
        [65536 * 2, 100],
        [65536 * 2, 128],
        [65536 * 2 + 1, 100],
        [65536 * 2 + 1, 128],
    ])("should encrypt (and decrypt) a file with ReadableStream", async function ([size, chunk]: number[]) {
        const e = new Encrypter()
        const d = new Decrypter()
        e.setScryptWorkFactor(12)
        e.setPassphrase("light-original-energy-average-wish-blind-vendor-pencil-illness-scorpion")
        d.addPassphrase("light-original-energy-average-wish-blind-vendor-pencil-illness-scorpion")

        const source = randomBytesStream(size, chunk)
        const sourceHash = new HashingTransformStream()
        const encrypted = await e.encrypt(source.pipeThrough(sourceHash))
        const expectedCiphertextSize = encrypted.size(size)
        const ciphertextSize = new SizeTransformStream()
        const encryptedWithSize = encrypted.pipeThrough(ciphertextSize)
        const decrypted = await d.decrypt(encryptedWithSize)
        assert.equal(size, decrypted.size(expectedCiphertextSize))
        const decryptedHash = new HashingTransformStream()
        await readAll(decrypted.pipeThrough(decryptedHash))
        assert.equal(ciphertextSize.size, expectedCiphertextSize)
        assert.deepEqual(sourceHash.digest, decryptedHash.digest)
    })
    it("should throw when using multiple passphrases", function () {
        const e = new Encrypter()
        e.setPassphrase("1")
        assert.throws(function () {
            e.setPassphrase("2")
        })
    })
    it("should throw when using passphrases and recipients", function () {
        const e = new Encrypter()
        e.setPassphrase("1")
        assert.throws(() => {
            e.addRecipient("age1tgyuvdlmpejqsdf847hevurz9szk7vf3j7ytfyqecgzvphvu2d8qrtaxl6")
        })
    })
    it("should throw when using recipients and passphrases", function () {
        const e = new Encrypter()
        e.addRecipient("age1tgyuvdlmpejqsdf847hevurz9szk7vf3j7ytfyqecgzvphvu2d8qrtaxl6")
        assert.throws(function () {
            e.setPassphrase("2")
        })
    })
    it("should throw when using bad recipients", function () {
        const e = new Encrypter()
        assert.throws(() => {
            e.addRecipient("age1tgyuvdlmpejqsdf847hevurz9szk7vf3j7ytfyqecgzvphvu2d8qrtaxl")
        })
        assert.throws(() => {
            e.addRecipient("AGE1tgyuvdlmpejqsdf847hevurz9szk7vf3j7ytfyqecgzvphvu2d8qrtaxl6")
        })
        assert.throws(() => {
            e.addRecipient("ag1tgyuvdlmpejqsdf847hevurz9szk7vf3j7ytfyqecgzvphvu2d8qrtaxl6")
        })
        assert.throws(() => {
            e.addRecipient("age1tgyuvdlmpejqsdf847hevurz9szk7vf3j7ytfyqecgzvphvu2d8qrtaxl7")
        })
    })
    it("should throw when using bad hybrid recipients", async function () {
        const e = new Encrypter()
        // Wrong prefix
        assert.throws(() => {
            e.addRecipient("age1pqinvalid")
        })
        // Valid prefix but wrong length (truncated)
        const identity = await generateHybridIdentity()
        const recipient = await identityToRecipient(identity)
        assert.throws(() => {
            e.addRecipient(recipient.slice(0, -5))
        })
    })
    it("should throw when using unrecognized recipient type", function () {
        const e = new Encrypter()
        assert.throws(() => {
            e.addRecipient("foo1tgyuvdlmpejqsdf847hevurz9szk7vf3j7ytfyqecgzvphvu2d8qrtaxl6")
        })
    })
    it("should throw when encrypting without recipients", async function () {
        await expect(new Encrypter().encrypt("age")).rejects.toThrow("no recipients specified")
    })
    it("should throw when a recipient produces an invalid stanza", async function () {
        const e = new Encrypter()
        e.addRecipient({
            wrapFileKey: () => [new Stanza(["example.com/x", "a\n-> injected"], new Uint8Array(32))],
        })
        await expect(e.encrypt("age")).rejects.toThrow("invalid stanza arguments")
    })
    it("should throw when encrypting to more than 1024 recipients", async function () {
        const e = new Encrypter()
        for (let i = 0; i < 1025; i++) {
            e.addRecipient({ wrapFileKey: () => [new Stanza(["example.com/x"], new Uint8Array(32))] })
        }
        await expect(e.encrypt("age")).rejects.toThrow("too many recipient stanzas")
    })
    it("should throw when using bad hybrid identities", function () {
        const d = new Decrypter()
        // Wrong prefix
        assert.throws(() => {
            d.addIdentity("AGE-SECRET-KEY-PQ-INVALID")
        })
        // Truncated identity
        assert.throws(() => {
            d.addIdentity("AGE-SECRET-KEY-PQ-1")
        })
    })
    it("should throw when using identities with non-ASCII characters", async function () {
        const identity = "AGE-SECRET-KEY-1RKH0DGHQ0FU6VLXX2VW6Y3W2TKK7KR4J36N9SNDXK75JHCJ3N6JQNZJF5J"
        // U+212A (Kelvin sign) lowercases to "k".
        const kelvin = identity.replace("1RK", "1R\u212A")
        assert.notEqual(kelvin, identity)
        const d = new Decrypter()
        assert.throws(() => { d.addIdentity(kelvin) })
        await expect(identityToRecipient(kelvin)).rejects.toThrow()
    })
    it("should not include identities in errors", async function () {
        const identities = [
            "AGE-SECRET-KEY-1RKH0DGHQ0FU6VLXX2VW6Y3W2TKK7KR4J36N9SNDXK75JHCJ3N6JQNZJF5K",
            await generateHybridIdentity() + "Q",
        ]
        for (const identity of identities) {
            const secret = identity.slice(20, 40)
            const d = new Decrypter()
            expect(() => { d.addIdentity(identity) }).toThrow()
            expect(() => { d.addIdentity(identity) }).not.toThrow(secret)
            await expect(identityToRecipient(identity)).rejects.toThrow()
            await expect(identityToRecipient(identity)).rejects.not.toThrow(secret)
        }
    })
    it("should throw when using unrecognized identity type", function () {
        const d = new Decrypter()
        assert.throws(() => {
            d.addIdentity("AGE-SECRET-KEY-FOO-1ABCDEFGH")
        })
    })
})

describe("post-quantum and classic recipients", function () {
    const x25519 = "age1tgyuvdlmpejqsdf847hevurz9szk7vf3j7ytfyqecgzvphvu2d8qrtaxl6"
    const tag = "age1tag1qt8lw0ual6avlwmwatk888yqnmdamm7xfd0wak53ut6elz5c4swx2yqdj4e"
    const hybridTag = bech32.encode("age1tagpq", bech32.toWords(ml_kem768_p256.keygen().publicKey), false)
    const custom = (stanzaType: string): Recipient => ({
        wrapFileKey: () => [new Stanza([stanzaType], new Uint8Array(32))],
    })

    it("should encrypt to post-quantum recipients", async function () {
        const identity = await generateHybridIdentity()
        const e = new Encrypter()
        e.addRecipient(await identityToRecipient(identity))
        e.addRecipient(hybridTag)
        e.addRecipient(custom("example.com/unknown"))
        const file = await e.encrypt("age")

        const d = new Decrypter()
        d.addIdentity(identity)
        assert.equal(await d.decrypt(file, "text"), "age")
    })
    it("should encrypt to classic recipients", async function () {
        const e = new Encrypter()
        e.addRecipient(x25519)
        e.addRecipient(tag)
        e.addRecipient(custom("piv-p256"))
        const file = await e.encrypt("age")

        const d = new Decrypter()
        d.addIdentity("AGE-SECRET-KEY-1RKH0DGHQ0FU6VLXX2VW6Y3W2TKK7KR4J36N9SNDXK75JHCJ3N6JQNZJF5J")
        assert.equal(await d.decrypt(file, "text"), "age")
    })
    it("should refuse to mix post-quantum and classic recipients", async function () {
        const pq = await identityToRecipient(await generateHybridIdentity())
        const cases: [string | Recipient, string | Recipient][] = [
            [pq, x25519],
            [x25519, pq],
            [hybridTag, tag],
            [pq, custom("piv-p256")],
            [custom("example.com/unknown"), x25519],
        ]
        for (const [a, b] of cases) {
            const e = new Encrypter()
            e.addRecipient(a)
            e.addRecipient(b)
            await expect(e.encrypt("age")).rejects.toThrow("can't mix post-quantum and classic recipients")
        }
    })
})

describe.skipIf(expect.getState().environment !== "node")("esbuild", function () {
    it("should tree shake", async function () {
        const result = await (await import("esbuild")).build({
            stdin: {
                // Not using "age-encryption" to load the TS files directly.
                contents: 'import * as age from "./lib/index.js"',
                resolveDir: __dirname + "/..",
            },
            bundle: true,
            write: false,
        })
        assert.equal(result.outputFiles.length, 1)
        assert.equal(result.outputFiles[0].text, "(() => {\n})();\n")
    })
})

class HashingTransformStream extends TransformStream<Uint8Array, Uint8Array> {
    digest: Uint8Array | null = null
    constructor() {
        const h = sha256.create()
        super({
            transform: (chunk, controller) => {
                h.update(chunk)
                controller.enqueue(chunk)
            },
            flush: () => {
                this.digest = h.digest()
            }
        })
    }
}

class SizeTransformStream extends TransformStream<Uint8Array, Uint8Array> {
    size = 0
    constructor() {
        super({
            transform: (chunk, controller) => {
                this.size += chunk.length
                controller.enqueue(chunk)
            }
        })
    }
}
