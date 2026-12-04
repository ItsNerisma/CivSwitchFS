// HIPC transport helpers: packet construction, descriptors and dispatch.

/*
 * CMIF framing magics. Every cmif request body opens with the tag "SFCI"
 * (Switch Framework Command Input) and every reply with "SFCO" (...Output),
 * stored as a little-endian u32. Three forms because the call sites differ:
 * SFCI_MAGIC is the BigInt passed to write32; SFCI_MAGIC_WORD is the same tag
 * as a plain number, for prepPacket's extra-word list; SFCO_MAGIC is the number
 * a reply's magic word is compared against.
 */
var SFCI_MAGIC = 0x49434653n;
var SFCI_MAGIC_WORD = 0x49434653;
var SFCO_MAGIC = 0x4F434653;

// ----- Low-level IPC -----

/*
 * Zero a buffer, write its HIPC header, then apply the extra words.
 *
 *   tag0  = HIPC word0 (type plus descriptor counts)
 *   tag1  = HIPC word1 (raw_words plus flags)
 *   words = [[offset, value], ...], the extra u32 writes
 */
function prepPacket(buf, tag0, tag1, words) {
    for (let i = 0n; i < 0x200n; i += 8n) {
        write64(buf + i, 0n);
    }
    write32(buf, BigInt(tag0 >>> 0));
    write32(buf + 4n, BigInt(tag1 >>> 0));
    for (const [off, v] of words) {
        write32(buf + BigInt(off), BigInt(v >>> 0));
    }
}

/*
 * Write the header of a type-2 domain request, the kind that addresses one object
 * of the session's domain table in word 0x14. The command word at 0x18 stays zero,
 * so the caller still chooses which command it sends.
 */
function writeDomainRequestHeader(buf, objectId) {
    prepPacket(buf, 4, 8, []);
    write8(buf + 0x10n, 2n);
    write32(buf + 0x14n, BigInt(objectId));
    write32(buf + 0x1Cn, 0n);
}

/*
 * Write an X (pointer) buffer descriptor at the given offset. The layout comes
 * from Switchbrew:
 *
 *   word0 bits 31:16 = size, 15:12 = address[35:32], 8:6 = address[38:36], 5:0 = index
 *   word1 = addr[31:0]
 *
 * descriptorIndex is the descriptor's rank in the request's X-descriptor list.
 */
function writeXDesc(buf, descOffset, dataAddr, dataSize, descriptorIndex) {
    descriptorIndex = descriptorIndex || 0;
    const addrLow  = Number(dataAddr & 0xFFFFFFFFn);
    const addr3235 = Number((dataAddr >> 32n) & 0xFn);
    const addr3638 = Number((dataAddr >> 36n) & 0x7n);
    const word0 = (dataSize << 16) | (addr3638 << 6) | (addr3235 << 12) |
        (descriptorIndex & 0x3F);
    write32(buf + BigInt(descOffset), BigInt(word0 >>> 0));
    write32(buf + BigInt(descOffset + 4), BigInt(addrLow >>> 0));
}

/*
 * Write an A (send) or B (receive) map-alias buffer descriptor: three u32 words
 * at descOffset giving the buffer size, its low address word, and a packed word
 * holding the descriptor mode plus the high bits of the address and size.
 *
 *   word0 = size[31:0]
 *   word1 = address[31:0]
 *   word2 = mode | address[38:36]<<2 | size[35:32]<<24 | address[35:32]<<28
 *
 * A and B descriptors share this layout; they differ only in which count the
 * HIPC header declares (the 1<<20 send / 1<<24 receive bit in prepPacket's tag0).
 * mode is the low transfer flag (1 = map-alias non-secure, 0 = secure).
 */
function writeMapAliasDesc(buf, descOffset, address, size, mode) {
    const addr = BigInt(address);
    const length = BigInt(size);
    const base = buf + BigInt(descOffset);
    const word2 = (BigInt(mode >>> 0) |
        (((addr >> 36n) & 0x7n) << 2n) |
        (((length >> 32n) & 0xFn) << 24n) |
        (((addr >> 32n) & 0xFn) << 28n)) & 0xFFFFFFFFn;
    write32(base, length & 0xFFFFFFFFn);
    write32(base + 4n, addr & 0xFFFFFFFFn);
    write32(base + 8n, word2);
}

/*
 * Send an IPC message through the dispatcher, from a heap buffer. A buffer that
 * differs from tpidrro_el0 is what forces the svc #0x22 path.
 */
function sendIPC(handle, buf) {
    return call_rop(IPC_SEND_DISPATCHER, BigInt(handle), buf, 0x1000n);
}

// Close a kernel handle through the svc #0x16 wrapper.
function closeHandle(handle) {
    return call_rop(F_CloseHandle, BigInt(handle));
}
