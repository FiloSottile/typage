import { describe, it, assert, expect } from "vitest"
import { base64nopad } from "@scure/base"
import { encodeHeader, encodeHeaderNoMAC, parseHeader, Stanza } from "../lib/format.js"
import { stream, readAll } from "../lib/io.js"

const to_string = (a: Uint8Array): string => new TextDecoder().decode(a)
const from_string = (s: string): Uint8Array => new TextEncoder().encode(s)

const exampleHeader = `age-encryption.org/v1
-> X25519 abc
0OrTkKHpE7klNLd0k+9Uam5hkQkzMxaqKcIPRIO1sNE
--- gxhoSa5BciRDt8lOpYNcx4EYtKpS0CJ06F3ZwN82VaM
this is the payload`

describe("parseHeader", () => {
    it("should parse a well formatted header", async () => {
        const h = await parseHeader(stream(from_string(exampleHeader)))
        assert.equal(h.stanzas.length, 1)
        assert.deepEqual(h.stanzas[0].args, ["X25519", "abc"])
        assert.deepEqual(h.stanzas[0].body, base64nopad.decode("0OrTkKHpE7klNLd0k+9Uam5hkQkzMxaqKcIPRIO1sNE"))
        assert.deepEqual(h.MAC, base64nopad.decode("gxhoSa5BciRDt8lOpYNcx4EYtKpS0CJ06F3ZwN82VaM"))
        assert.deepEqual(await readAll(h.rest), from_string("this is the payload"))
    })
    it("should reencode to the original header", async () => {
        const h = await parseHeader(stream(from_string(exampleHeader)))
        assert.deepEqual(encodeHeaderNoMAC(h.stanzas), h.headerNoMAC)
        const got = to_string(encodeHeader(h.stanzas, h.MAC)) + to_string(await readAll(h.rest))
        assert.deepEqual(got, exampleHeader)
    })
})

describe("parseHeader limits", () => {
    const intro = "age-encryption.org/v1\n"
    const footer = "--- gxhoSa5BciRDt8lOpYNcx4EYtKpS0CJ06F3ZwN82VaM\n"
    const parse = (header: string) => parseHeader(stream(from_string(header)))

    it("should reject a header without stanzas", async () => {
        await expect(parse(intro + footer)).rejects.toThrow("no recipient stanzas")
    })
    it("should reject a header with more than 1024 stanzas", async () => {
        const h = await parse(intro + "-> X25519 abc\n\n".repeat(1024) + footer)
        assert.equal(h.stanzas.length, 1024)
        await expect(parse(intro + "-> X25519 abc\n\n".repeat(1025) + footer)).rejects.toThrow("more than 1024")
    })
    it("should reject a stanza with more than 128 arguments", async () => {
        const h = await parse(intro + "-> test" + " a".repeat(128) + "\n\n" + footer)
        assert.equal(h.stanzas[0].args.length, 129)
        await expect(parse(intro + "-> test" + " a".repeat(129) + "\n\n" + footer)).rejects.toThrow("invalid stanza")
    })
    it("should reject a header larger than 2 MiB", async () => {
        const header = (argLength: number) => intro + "-> test " + "a".repeat(argLength) + "\n\n" + footer
        const maxArgLength = 2 * 1024 * 1024 - header(0).length
        const h = await parse(header(maxArgLength) + "payload")
        assert.equal(h.headerSize, 2 * 1024 * 1024)
        await expect(parse(header(maxArgLength + 1) + "payload")).rejects.toThrow("header is larger than")
    })
    it("should stop reading a long line after 2 MiB", async () => {
        let pulled = 0
        const endless = new ReadableStream<Uint8Array>({
            pull(controller) {
                const chunk = new Uint8Array(64 * 1024).fill("a".charCodeAt(0))
                pulled += chunk.length
                controller.enqueue(chunk)
            },
        })
        await expect(parseHeader(endless)).rejects.toThrow("header is larger than")
        assert.isBelow(pulled, 3 * 1024 * 1024)
    })
    it("should not limit the payload", async () => {
        const payload = new Uint8Array(3 * 1024 * 1024)
        const h = await parseHeader(stream(new Uint8Array([...from_string(intro + "-> X25519 abc\n\n" + footer), ...payload])))
        assert.equal((await readAll(h.rest)).length, payload.length)
    })
})

describe("encodeHeaderNoMAC", () => {
    const body = new Uint8Array(32)
    it("should reject invalid stanza arguments", () => {
        const invalid = [[], [""], ["X25519", ""], ["X25519 abc"], ["X25519", "a\n-> b"], ["X25519", "\u00e4"], ["X25519\t"]]
        for (const args of invalid) {
            assert.throws(() => encodeHeaderNoMAC([new Stanza(args, body)]), "invalid stanza arguments")
        }
    })
    it("should reject a header without stanzas", () => {
        assert.throws(() => encodeHeaderNoMAC([]), "no recipient stanzas")
    })
    it("should reject a stanza with more than 128 arguments", () => {
        encodeHeaderNoMAC([new Stanza(["test", ...new Array<string>(128).fill("a")], body)])
        assert.throws(() => encodeHeaderNoMAC([new Stanza(["test", ...new Array<string>(129).fill("a")], body)]), "invalid stanza arguments")
    })
    it("should reject a header larger than 2 MiB", () => {
        const mac = new Uint8Array(32)
        const stanza = (bodyLength: number) => new Stanza(["test"], new Uint8Array(bodyLength))
        assert.isAtMost(encodeHeader([stanza(1024 * 1024)], mac).length, 2 * 1024 * 1024)
        assert.throws(() => encodeHeader([stanza(2 * 1024 * 1024)], mac), "header is larger than")
    })
    it("should reject a header with more than 1024 stanzas", () => {
        const s = new Stanza(["X25519", "abc"], body)
        encodeHeaderNoMAC(new Array<Stanza>(1024).fill(s))
        assert.throws(() => encodeHeaderNoMAC(new Array<Stanza>(1025).fill(s)), "too many recipient stanzas")
    })
})

describe("base64nopad.decode", () => {
    it("should parse a valid base64 string", () => {
        assert.deepEqual(base64nopad.decode("dGVzdA"), from_string("test"))
    })
    it("should parse a valid base64 string with spare bits", () => {
        assert.deepEqual(base64nopad.decode("dGVzdDI"), from_string("test2"))
    })
    it("should reject a non-canonical base64 string", () => {
        assert.throws(() => { base64nopad.decode("dGVzdDJ") })
    })
    it("should reject a base64 string with padding", () => {
        assert.throws(() => { base64nopad.decode("dGVzdDI=") })
    })
})
