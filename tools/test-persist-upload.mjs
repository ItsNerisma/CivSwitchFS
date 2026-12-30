/*
 * Host-side check of tools/persist-upload.mjs against a local HTTP server that mimics the
 * sw2-webfile-manager upload endpoint.
 */

import assert from "node:assert/strict";
import http from "node:http";
import {mkdtemp, rm, writeFile} from "node:fs/promises";
import {tmpdir} from "node:os";
import path from "node:path";
import {buildAndUpload, parseArgs, SAVE_PATH, uploadSave} from "./persist-upload.mjs";

const received = [];
let failNext = false;
const server = http.createServer(async (request, response) => {
    const chunks = [];

    for await (const chunk of request) {
        chunks.push(chunk);
    }

    const body = Buffer.concat(chunks);
    const url = new URL(request.url, "http://localhost");
    const entry = {method: request.method, pathname: url.pathname, query: url.searchParams,
        headers: request.headers, body};

    received.push(entry);

    if (failNext) {
        failNext = false;
        response.writeHead(404, {"Content-Type": "application/json"});
        response.end(JSON.stringify({error: {code: "parent_not_found", message: "The destination folder does not exist."}}));
        return;
    }

    response.writeHead(200, {"Content-Type": "application/json"});
    response.end(JSON.stringify({path: url.searchParams.get("path"), size: body.length, replaced: true}));
});

await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));

const port = server.address().port;
const tempDir = await mkdtemp(path.join(tmpdir(), "cfs-persist-upload-"));

try {
    const filePath = path.join(tempDir, "XSTRIG.Civ7Save");
    const bytes = Buffer.concat([Buffer.from("CIV7", "latin1"), Buffer.alloc(64, 0x5a)]);

    await writeFile(filePath, bytes);

    const result = await uploadSave({host: "127.0.0.1", port, filePath});

    assert.equal(result.path, SAVE_PATH);
    assert.equal(result.bytes, bytes.length);
    assert.equal(result.replaced, true);
    assert.equal(received.length, 1);
    assert.equal(received[0].method, "POST");
    assert.equal(received[0].pathname, "/api/upload");
    assert.equal(received[0].query.get("volume"), "save");
    assert.equal(received[0].query.get("path"), SAVE_PATH);
    assert.equal(received[0].query.get("overwrite"), "1");
    assert.deepEqual(received[0].body, bytes);
    assert.equal(received[0].headers["content-length"], String(bytes.length));

    failNext = true;
    await assert.rejects(() => uploadSave({host: "127.0.0.1", port, filePath}),
                         /Upload failed with HTTP 404: The destination folder does not exist\./);

    const badPath = path.join(tempDir, "bad.bin");

    await writeFile(badPath, Buffer.alloc(64, 0x41));
    await assert.rejects(() => uploadSave({host: "127.0.0.1", port, filePath: badPath}),
                         /Not a Civ VII save/);
    assert.equal(received.length, 2);

    assert.equal(parseArgs(["192.168.1.20"]).build, true);
    assert.equal(parseArgs(["192.168.1.20"]).chain, true);
    assert.equal(parseArgs(["192.168.1.20", "--split"]).split, true);
    assert.equal(parseArgs(["192.168.1.20", "--no-build"]).build, false);

    received.length = 0;

    const buildDir = path.join(tempDir, "build");
    const built = await buildAndUpload({
        host: "127.0.0.1",
        port,
        filePath: path.join(buildDir, "XSTRIG.Civ7Save"),
        build: true,
        buildOptions: {outputDir: buildDir, minifyPayload: true}
    });

    assert.ok(built.bytes > 1024, "built save is " + built.bytes + " bytes");
    assert.equal(received.length, 1);
    assert.equal(received[0].body.subarray(0, 4).toString("latin1"), "CIV7");
    assert.equal(received[0].query.get("path"), SAVE_PATH);

    console.log("persist upload: request format, errors and automatic build OK");
} finally {
    server.close();
    await rm(tempDir, {recursive: true, force: true});
}
