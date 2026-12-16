import { assert, it, expect } from "vitest"
import { armor, Decrypter, Encrypter, identityToRecipient } from "../lib/index.js"

// Public test identity from age v1.4.0, cmd/age/testdata/hybrid.txt.
// printf 'Hello, age!' | age -a -r "$(age-keygen -y identity.txt)"
const identity = "AGE-SECRET-KEY-PQ-16XDSLZ3XCSZ3236YJ5J0T9NAPLZTP96LJKQCVHJYUDTQVJR5J5PQTDPQCX"
const ciphertext = `-----BEGIN AGE ENCRYPTED FILE-----
YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IG1sa2VtNzY4eDI1NTE5IHBKSTBad1RD
VVlwUDY3VjVlZDRHSmpqcmdNdXh1Q2lyT1VieVBObnRQejh3aWFGQi85cGF4ZDUr
VHVpcEdGbUg3Y3BKZ1B6MS9JNFlGWksrWEo2MHdjRWxPWjMrSnFNT2V0ZXlUL2pl
SEV3TmZFbHNOaFhjL2lMSklYbEFuRGR3NXM3ZnZGK3RsQ2V0RjNPUXFRU0s3cFdG
Njg5eUM2R3BwMkk5RUl1MCsxa0Z3THcwSlhyWkw4Q0NCNE82dTg5YlFGVlFJSUxD
UndjZWZoMUZBZ0R2bkRvN1hHSlE2bVR1RzVUT0RldWc3Ty80dW1wWTJ6TTVwY2lM
b3h0WTVEM3A1MFVxUHdZUW5WVGNYdkRwUTdVS3VUU1V3Y0djdG1mWGtFK2paanJU
WmlaTytSTU9LKzJ3dk1rYzliNkJzRHJVcml0TnZRRzEyZXhWdEhCbnhCVVNwcS91
QkpDN0g4YUV4Y3BxaDNuWlVMTTZZYmphRkJFVWw5V2RvbGI1OEhBTDA3WjljR1RE
UW8yNk50d1NTcDNBTGpnOWJ3WGVRY0IwUUsrWGhvOFJwVURwSGN0bEVjVWhUcEUw
V2RNNEl3TDRNcFlxY1RWNkFGZklJQTB1SUsrcFdGN21RdHhrbjhZZ0Nkbkk1N2xw
RUgyQlR5L25PRW1TVFhXUjFIUVJpWGJxeXorM3RCUmhpODE5ZzdGWEJTTzQ2V1Fm
bXFrVTdFRGh1QThZTWRhTUF6ZnJvV3F1eGVvQVpVWkl5cnF0QTZZbHo4SWVRUDdq
aGZMWjMyMXdlZXNsWXV0UG4zcWdoOXdJUE5xOXhoeUVqN1Y0K2xZU0NncGtGQ1hh
VFhLWlJ0RjBPWHdwdWZnWXFrY3FpR0JwbWgwYXNCWGhla1FJY3pieitKMG9HMm1h
MDZnKytYZzRaZUpGMVhQNXR5cy83b2s0VmFibUw2K3FFclJoK1NqVmpMQkN0Zk11
M3RQdjNRV3l1L2pEV3BVd2src005Vy8vSE9IUG5RN1I2ZzZ6YmZDdHgwRXY4MXdm
RzFYcXN5OThUSWdHQktldmdsUHREbUkrQ1ByQlExZEwxMDZreEkyNjhhWHNHaVVN
V1hCaDJCMHQ3YzR6VWZpbTBEWWtWMkxiWVdmSmZyTDhHVkk4Qk5hdHUzRUw5VEVz
eE44MFlicE00Ry9hbklUYzRaRnZKK0l2TVFvdjZuQUtHekJHeWxFOHc4cnEvL2N5
U1BJakhpK1NVSXVkOG9iV0NVdUZkWG0xTWdsalg1ZVpIbjkyQkcyMTNIeUN4TnNW
ZjFwNlo0bml5RmF4STFjYURYRGc2SW5idUgvaFFDUm43ZzE5Yzd1WGlRVW52V3Bt
WWg1eVlNRmNHbEJoazNIUWdQa05TMEt3RUlteCtNdUZjYkpqcXE1TWl2S1BmMEgx
MEMxOEhONXQ0T3o5TFdHRnZaSTBYMVFPSkpOT3hkd3RoWlBpRGtvdVFKSU9oTGd0
Z2lJV3lKcklmL2RYN1hhVkdXZWpVS21HUmRnTEI0R2o5Y2FleGUwNWVXcS9oSGpV
cVJCdEpDbUMwaWxjVktKcmZLdlJjcFNtQlBYTnZwaDcybFk1VlJhdVd6RTRFbHg0
ZEZ0c21XclFpbEJEUkw5dHdQaFhVMWltQ2gxMFBTaGNReEo4Y1J6NUFzL1plSzB6
WmtSSTlJbzBlYmNSaGJzK1kwOExFZjVMbnRCdmoyeXdlZVBlQStSK3J1QmtIM1Iw
cDNFTFk1cDZCVi9RYk5wZ1BnUUJyVUNhTVpGaGErQzBuY01JREF5bHVlQmNvREdi
UmFCN2dab2pZRUlZMzRqaVhxYTRpaXVTS3dBVUxjT2N1V1V4ZE95ZEs4NmRQbVh1
alpjTDd6TC9GU3hCd3JoRkRCTnlsQnJDbWV4Tjd3NHU0YlQ2Q1RtR2F1VFFSMmpl
V0pNS2U0VW4wSFpJVjQwTlpDNW9XNzl4aEV0Wm5SbklUZU03cEYzZGhJeWdIdwpR
N2E3TkN1RDBVOTdmR01wWkFHQ2VoaUxnR1YzSHdaQ0tMMWxzd2o1emd3Ci0tLSBs
OElTQm50a2ZUT2liNFhrN1VFSk1mWVpPSkc5MVg4SU1qN1Nzd3lmcTBFCrTWId9f
e33S2l1bosiOZzirMiFaHtfwN9VCMli+i4uwG1yTENKO0tEAOYU=
-----END AGE ENCRYPTED FILE-----
`

async function decrypt(file: Blob) {
    const d = new Decrypter()
    d.addIdentity(identity)
    return new Response(await d.decrypt(file.stream())).blob()
}

it("decrypts a hybrid file produced by the age v1.4.0 CLI", async function () {
    const file = new File([new Uint8Array(armor.decode(ciphertext))], "message.age")
    assert.equal(await (await decrypt(file)).text(), "Hello, age!")
    await expect(decrypt(file.slice(0, -1))).rejects.toThrow()
})

it("round-trips a hybrid File across a STREAM chunk boundary", async function () {
    const input = new Uint8Array(65537)
    input.set([1, 2], 65535)
    const file = new File([input], "message")
    const e = new Encrypter()
    e.addRecipient(await identityToRecipient(identity))
    const encrypted = await new Response(await e.encrypt(file.stream())).blob()
    const output = await decrypt(encrypted)
    assert.deepEqual(new Uint8Array(await output.arrayBuffer()), input)
})
