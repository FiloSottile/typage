import { base64nopad } from "@scure/base"
import { LineReader, flatten, prepend } from "./io.js"

/**
 * A stanza is a section of an age header. This is part of the low-level
 * {@link Recipient} and {@link Identity} APIs.
 */
export class Stanza {
    /**
     * All space-separated arguments on the first line of the stanza.
     * Each argument is a string that does not contain spaces.
     * The first argument is often a recipient type, which should look like
     * `example.com/...` to avoid collisions.
     */
    readonly args: string[]
    /**
     * The raw body of the stanza. This is automatically base64-encoded and
     * split into lines of 48 characters each.
     */
    readonly body: Uint8Array

    constructor(args: string[], body: Uint8Array) {
        this.args = args
        this.body = body
    }
}

async function parseNextStanza(hdr: LineReader): Promise<{ s: Stanza, next?: never } | { s?: never, next: string }> {
    const argsLine = await hdr.readLine()
    if (argsLine === null) {
        throw Error("invalid stanza")
    }
    const args = argsLine.split(" ")
    if (args.length < 2 || args.shift() !== "->") {
        return { next: argsLine }
    }
    if (args.length > 1 + maxArgs) {
        throw Error("invalid stanza")
    }
    for (const arg of args) {
        if (arg.length === 0) {
            throw Error("invalid stanza")
        }
    }

    const bodyLines: Uint8Array[] = []
    for (; ;) {
        const nextLine = await hdr.readLine()
        if (nextLine === null) {
            throw Error("invalid stanza")
        }
        const line = base64nopad.decode(nextLine)
        if (line.length > 48) {
            throw Error("invalid stanza")
        }
        bodyLines.push(line)
        if (line.length < 48) {
            break
        }
    }
    const body = flatten(bodyLines)

    return { s: new Stanza(args, body) }
}

export async function parseHeader(header: ReadableStream<Uint8Array>): Promise<{
    stanzas: Stanza[], MAC: Uint8Array,
    headerNoMAC: Uint8Array, headerSize: number,
    rest: ReadableStream<Uint8Array>,
}> {
    const hdr = new LineReader(header, maxHeaderSize)
    const versionLine = await hdr.readLine()
    if (versionLine !== "age-encryption.org/v1") {
        throw Error("invalid version " + (versionLine ?? "line"))
    }

    const stanzas: Stanza[] = []
    for (; ;) {
        const { s, next: macLine } = await parseNextStanza(hdr)
        if (s !== undefined) {
            if (stanzas.length === maxStanzas) {
                throw Error(`header has more than ${maxStanzas.toString()} recipient stanzas`)
            }
            stanzas.push(s)
            continue
        }

        if (!macLine.startsWith("--- ")) {
            throw Error("invalid header")
        }
        if (stanzas.length === 0) {
            throw Error("no recipient stanzas")
        }
        const MAC = base64nopad.decode(macLine.slice(4))
        const { rest, transcript } = hdr.close()
        const headerNoMAC = transcript.slice(0, transcript.length - 1 - macLine.length + 3)
        return { stanzas, headerNoMAC, MAC, headerSize: transcript.length, rest: prepend(header, rest) }
    }
}

// Header limits enforced on both parsing and encoding, matching age v1.3.2+.
const maxHeaderSize = 2097152 // 2 MiB, including the MAC line
const maxStanzas = 1024
const maxArgs = 128 // excluding the stanza type

// Non-empty printable ASCII without spaces.
function isValidArg(s: string): boolean {
    return /^[\x21-\x7e]+$/.test(s)
}

export function encodeHeaderNoMAC(recipients: Stanza[]): Uint8Array {
    if (recipients.length === 0) {
        throw Error("no recipient stanzas")
    }
    if (recipients.length > maxStanzas) {
        throw Error(`too many recipient stanzas: maximum is ${maxStanzas.toString()}`)
    }
    for (const s of recipients) {
        if (s.args.length === 0 || s.args.length > 1 + maxArgs || !s.args.every(isValidArg)) {
            throw Error("invalid stanza arguments")
        }
    }

    const lines: string[] = []
    lines.push("age-encryption.org/v1\n")

    for (const s of recipients) {
        lines.push("-> " + s.args.join(" ") + "\n")
        for (let i = 0; i < s.body.length; i += 48) {
            let end = i + 48
            if (end > s.body.length) end = s.body.length
            lines.push(base64nopad.encode(s.body.subarray(i, end)) + "\n")
        }
        if (s.body.length % 48 === 0) lines.push("\n")
    }

    lines.push("---")
    return new TextEncoder().encode(lines.join(""))
}

export function encodeHeader(recipients: Stanza[], MAC: Uint8Array): Uint8Array {
    const header = flatten([
        encodeHeaderNoMAC(recipients),
        new TextEncoder().encode(" " + base64nopad.encode(MAC) + "\n")
    ])
    if (header.length > maxHeaderSize) {
        throw Error(`header is larger than ${maxHeaderSize.toString()} bytes`)
    }
    return header
}
