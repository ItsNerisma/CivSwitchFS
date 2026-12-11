// Session helpers: open fsp-srv sessions and turn them into domain sessions.

// ----- Session management -----

/*
 * Open a fresh fsp-srv session through Service Manager plus SetCurrentProcess.
 *
 * Returns the session handle, or 0 on failure. The caller closes it with
 * closeHandle() when it is done.
 */
function openFspSession() {
    return openFspSessionDiagnostic().handle;
}

/**
 * Open a fresh fsp-srv session and name the step that refused it.
 *
 * openFspSession collapses three distinct refusals into a zero handle, which is all the
 * payload needs and not enough for a capacity probe: a full service port, an exhausted sm
 * handle and a refused SetCurrentProcess call for different answers.
 *
 * @param {bigint} [pktBuf] Optional caller-owned 0x2000 packet, reused across a session
 * ladder so the probe does not allocate one page per open.
 * @returns {{handle: number, step: string, rc: number, result: number, transport: number}}
 * step is "ok", "sm-service", "handle", "transport" or "set-process"; the handle is 0
 * unless step is "ok".
 */
function openFspSessionDiagnostic(pktBuf) {
    call_rop(SM_Initialize);
    var name = allocRawTracked(16);
    writeStr(name, "fsp-srv");
    var out = allocRawTracked(16);
    write64(out, 0n);
    var rc = call_rop(SM_GetService, out, name);
    call_rop(SM_Finalize);

    if (rc !== 0n) {
        return {handle: 0, step: "sm-service", rc: Number(rc), result: 0, transport: 0};
    }

    var handle = Number(read32(out)) >>> 0;

    if (!handle) {
        return {handle: 0, step: "handle", rc: 0, result: 0, transport: 0};
    }

    // SetCurrentProcess (cmd 1, with send_pid=true in the special header).
    var buf = pktBuf || allocPage(0x2000);
    prepPacket(buf, 4, (10 | 0x80000000) >>> 0, []);
    write32(buf + 0x08n, 1n);
    write64(buf + 0x0Cn, 0n);
    write32(buf + 0x20n, 0x49434653n);
    write32(buf + 0x28n, 1n);
    var transport = Number(sendIPC(handle, buf)) >>> 0;

    if (transport !== 0) {
        closeHandle(handle);
        return {handle: 0, step: "transport", rc: 0, result: 0, transport};
    }

    var reply = cmifReply(buf);

    if (reply.result !== 0) {
        closeHandle(handle);
        return {handle: 0, step: "set-process", rc: 0, result: reply.result, transport: 0};
    }

    return {handle, step: "ok", rc: 0, result: 0, transport: 0};
}

/*
 * Clone a domain object, which yields a plain handle of our own.
 * The call is Control cmd=1 (CopyFromCurrentDomain) on the session.
 *
 * Returns the new handle (u32), or 0 on failure.
 */
function cloneObject(sessionHandle, domainObjId) {
    const buf = allocPage(0x2000);
    prepPacket(buf, 5, 9, [
        [16, 0x49434653],    // SFCI magic
        [24, 1],             // cmd = CopyFromCurrentDomain
        [32, domainObjId]    // which domain object to clone
    ]);
    sendIPC(sessionHandle, buf);
    const reply = cmifReply(buf);

    if (reply.result !== 0 || reply.moves.length === 0) {
        return 0;
    }

    return reply.moves[0];
}

/*
 * Open a domain fsp-srv session in four steps: SM, fsp-srv, SetCurrentProcess, then
 * ConvertToDomain.
 *
 * Returns { handle, rootObj }, or null on failure. The caller closes
 * closeHandle(result.handle) when it is done.
 */
function openDomainSession() {
    var h = openFspSession();

    if (!h) {
        return null;
    }

    var buf = allocPage(0x2000);
    prepPacket(buf, 5, 8, []);             // Control type=5, 8 raw words
    write32(buf + 0x10n, 0x49434653n);     // SFCI magic
    write32(buf + 0x18n, 0n);              // cmd 0 = ConvertCurrentObjectToDomain
    sendIPC(h, buf);
    var magic = Number(read32(buf + 0x10n)) >>> 0;

    if (magic !== 0x4F434653) {
        closeHandle(h);
        return null;
    }

    var reply = cmifReply(buf);

    if (reply.result !== 0) {
        closeHandle(h);
        return null;
    }

    var root = Number(read32(buf + BigInt(reply.data))) >>> 0;
    return { handle: h, rootObj: root };
}
