/** Build a standalone CivSwitchFS image, then the save installer that ships it. */

import {createHash} from "node:crypto";
import {deflateRawSync, inflateRawSync} from "node:zlib";
import {mkdir, readFile, writeFile} from "node:fs/promises";
import {createContext, runInContext} from "node:vm";
import path from "node:path";
import {fileURLToPath} from "node:url";
import esbuild from "esbuild";
import {buildPayload, normalizeRelayHost, normalizeRelayPort, ROOT} from "./bundle.mjs";

const PROFILE = "civ7-sdk-19f22ec5";
const MAX_LOADER_BYTES = 1_000_000;
// The combined chain compresses to roughly 200 KB of stage; keep headroom for
// the next core port instead of fitting the ceiling to one build.
const MAX_STAGE_BYTES = 500_000;
const BOOTSTRAP_ANCHOR = "            let setupFails = 0;";
const PERSIST_DIR = path.join(ROOT, "persist");
// The save trigger embeds the stage as HTML-escaped text, not hex. Keep the
// Z85 alphabet free of '<' and '&' so the encoded blob needs no escaping at all.
const Z85_ALPHABET = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-:+=^!/*?_,>()[]{}@%$#";
const Z85_DECODER = "function Z85(s){var A=" + JSON.stringify(Z85_ALPHABET) +
    ",m={},i,o=[],v;for(i=0;i<85;i++)m[A[i]]=i;" +
    "for(i=0;i<s.length;i+=5){v=(((m[s[i]]*85+m[s[i+1]])*85+m[s[i+2]])*85+m[s[i+3]])*85+m[s[i+4]];" +
    "o.push(v>>>24&255,v>>>16&255,v>>>8&255,v&255)}return o}";
const SAVE_FILE_NAME = "XSTRIG.Civ7Save";
const TEMPLATE_BYTES = 1_159_730;
const TEMPLATE_SHA256 = "32fa8a0d6dd0a480d8e541e63ea44c4619bc6f7be4282cfc3cb6a4f6d305dfae";

export async function buildPersistentImage(options = {}) {
    const debugPayload = options.debugPayload === true;
    const minifyPayload = options.minifyPayload === true;
    const relayHost = options.relayHost || "";
    const relayPort = options.relayPort || 0;

    if (debugPayload && minifyPayload) {
        throw new Error("Choose either --debug-payload or --minify-payload");
    }

    const corePath = options.corePath || path.join(PERSIST_DIR, "core.js");
    const templatePath = options.templatePath || path.join(PERSIST_DIR, "save_template.bin");
    const decoderPath = options.decoderPath || path.join(PERSIST_DIR, "compress_stage.js");
    const outputDir = options.outputDir === undefined ? path.join(ROOT, "dist/persist") : options.outputDir;

    const [core, template, decoderSource, saveCodecSource, upstreamLicense, localLicense, packageJson] = await Promise.all([
        readFile(corePath, "utf8"),
        readFile(templatePath),
        readFile(decoderPath, "utf8"),
        readFile(path.join(PERSIST_DIR, "save-codec.js"), "utf8"),
        readFile(path.join(PERSIST_DIR, "LICENSE"), "utf8"),
        readFile(path.join(ROOT, "LICENSE"), "utf8"),
        readFile(path.join(ROOT, "package.json"), "utf8")
    ]);

    if (!upstreamLicense.includes("Copyright (c) 2026 Gezine") ||
        !upstreamLicense.includes("Permission is hereby granted")) {
        throw new Error("CivSwitch bootstrap license not recognized");
    }

    const decoderMatch = decoderSource.match(/const DECODER = `([\s\S]*?)`;/);

    if (!decoderMatch) {
        throw new Error("Stage decoder not found");
    }

    const built = await buildPayload({
        entry: options.chain ? path.join(ROOT, "src/chain.mjs")
            : options.split ? path.join(ROOT, "src/chain-sd.mjs")
                : undefined,
        debug: debugPayload,
        minifyIdentifiers: minifyPayload,
        relayHost: relayHost,
        relayPort: relayPort,
        forceVerbose: relayHost !== ""
    });
    let payload = built.payload;

    if (minifyPayload) {
        const minified = await esbuild.transform(payload, {
            loader: "js",
            target: "es2020",
            minifyWhitespace: true,
            minifyIdentifiers: true,
            minifySyntax: true,
            charset: "ascii",
            legalComments: "none"
        });
        payload = minified.code;
    }

    const assembled = injectPayload(core, payload);

    /*
     * Keep every outer lexical name visible to the direct eval inside the payload.
     * Whitespace-only minification is what preserves the bootstrap's compatibility
     * contract.
     */
    const transformed = await esbuild.transform(assembled, {
        loader: "js",
        target: "es2020",
        minifyWhitespace: true,
        minifyIdentifiers: false,
        minifySyntax: false,
        charset: "ascii",
        legalComments: "none"
    });
    const standalone = transformed.code.trim() + "\n";
    const compressed = deflateRawSync(Buffer.from(standalone, "ascii"), {level: 9});

    if (inflateRawSync(compressed).toString("ascii") !== standalone) {
        throw new Error("Stage compression round-trip failed");
    }

    let decoder = withZ85Decoder(decoderMatch[1]);

    if (minifyPayload) {
        const minified = await esbuild.transform(decoder, {
            loader: "js",
            target: "es2020",
            minifyWhitespace: true,
            minifyIdentifiers: true,
            minifySyntax: true,
            charset: "ascii",
            legalComments: "none"
        });
        decoder = minified.code;
    }

    const encoded = encodeZ85(compressed);
    const decodeExpression = "str(inflate(Z85(" + JSON.stringify(encoded) + ")))";
    const stage =
        "/*civswitchfs profile=" + PROFILE + "*/\n" +
        licenseBlock("CivSwitchFS", localLicense) +
        licenseBlock("CivSwitch", upstreamLicense) +
        decoder + "\neval(" + decodeExpression + ");\n";
    const stageBytes = Buffer.from(stage, "ascii");

    verifyStageDecode(stage, standalone);

    // The ASCII range check is the whole point here: the stage has to stay pure ASCII.
    // A raw text node also preserves the stage only when it has no NUL or CR.
    // oxlint-disable-next-line no-control-regex
    if (!/^[\x00-\x7f]*$/.test(stage) || stageBytes.length > MAX_STAGE_BYTES) {
        throw new Error(
            "Persistent image too large or contains non-ASCII characters");
    }

    if (/[\0\r]/.test(stage)) {
        throw new Error("Persistent image contains a control character");
    }

    const image = {
        profile: PROFILE,
        version: "civswitchfs-" + JSON.parse(packageJson).version +
            (options.chain ? "+kaihen" : options.split ? "+kaihen-sd" : ""),
        stage,
        bytes: stageBytes.length,
        chain: options.chain === true,
        split: options.split === true,
        triggerTiming: false,
        hideTriggerText: !options.showText,
        debugPayload,
        minifyPayload
    };
    const saveCodec = loadSaveCodec(saveCodecSource);
    const save = buildTriggerSave(saveCodec, template, stage, image.hideTriggerText);
    const saveSha256 = sha256Bytes(save);
    const sources = await Promise.all(["save-codec", "save-fs", "installer"].map(name =>
        readFile(path.join(PERSIST_DIR, name + ".js"), "utf8"))
    );
    const persistCore = `var __cfsPersistCore = {
        sdk_base:sdk_base, read32:read32, read64:read64, read8:read8,
        write32:write32, write8:write8, read_buffer:read_buffer,
        write_buffer:write_buffer, malloc:malloc, free:free, call_rop:call_rop
    };`;
    const installerEntry = `
        var __cfsPersistMessage = '';
        window.__cfsPersistInstaller = window.__cfsCreateInstaller({
            openFS:function(){return window.__cfsCreateSaveFS(__cfsPersistCore);},
            exclusive:function(task){return task();},
            status:function(state){
                if(state.busy && state.message.indexOf('Failure:') !== 0 &&
                    state.message.indexOf('Installed.') !== 0 &&
                    state.message !== __cfsPersistMessage){
                    __cfsPersistMessage = state.message;
                    log(state.message);
                }
            }
        });
        window.__cfsPersistInstaller.offer(${JSON.stringify(image)});
        log('CivSwitchFS persistence installer ready.');
    `;
    const bootstrap = await esbuild.transform(sources.join("\n;\n") + "\n" + persistCore + "\n" + installerEntry,
                                              {
                                                  loader: "js",
                                                  target: "es2020",
                                                  minifyWhitespace: true,
                                                  minifyIdentifiers: false,
                                                  minifySyntax: false,
                                                  charset: "ascii",
                                                  legalComments: "none"
                                              }
    );
    const bootstrapText = bootstrap.code.trim() + "\n";

    // oxlint-disable-next-line no-control-regex
    if (!/^[\x00-\x7f]*$/.test(bootstrapText) ||
        Buffer.byteLength(bootstrapText, "ascii") >= MAX_LOADER_BYTES) {
        throw new Error(
            "Installer bootstrap too large or contains non-ASCII characters");
    }

    const probe = decoder + "\nvar decoded = " + decodeExpression + ";\n" +
        "log('STAGE DECODE ' + (decoded.length === " + standalone.length +
        " && decoded.slice(0, 16) === " + JSON.stringify(standalone.slice(0, 16)) +
        " ? 'OK' : 'FAILED'));\n";
    const manifest = {
        profile: PROFILE,
        version: image.version,
        bytes: image.bytes,
        hideTriggerText: image.hideTriggerText,
        debugPayload: image.debugPayload,
        minifyPayload: image.minifyPayload,
        saveFile: SAVE_FILE_NAME,
        saveBytes: save.length,
        saveSha256: saveSha256
    };

    await mkdir(outputDir, {recursive: true});
    await Promise.all([
        writeFile(path.join(outputDir, "standalone.js"), stage, "ascii"),
        writeFile(path.join(outputDir, "persist-bootstrap.js"), bootstrapText, "ascii"),
        writeFile(path.join(outputDir, "save-template.bin"), template),
        writeFile(path.join(outputDir, SAVE_FILE_NAME), save),
        writeFile(path.join(outputDir, "stage-probe.js"), probe, "ascii"),
        writeFile(path.join(outputDir, "LICENSE-CivSwitchFS.txt"), localLicense),
        writeFile(path.join(outputDir, "LICENSE-CivSwitch.txt"), upstreamLicense),
        writeFile(path.join(outputDir, "install-image.json"), JSON.stringify(manifest, null, 2) + "\n")
    ]);
    let payloadMode;

    if (image.debugPayload) {
        payloadMode = "diagnostic, not minified";
    } else if (image.minifyPayload) {
        payloadMode = "minified (shortened ESM names)";
    } else {
        payloadMode = "whitespace compacted, names preserved";
    }

    console.log(`Persistent image: ${image.bytes} bytes; bootstrap: ` +
        `${Buffer.byteLength(bootstrapText)} bytes; payload: ${Buffer.byteLength(payload)}` +
        ` bytes (${payloadMode}).`
    );
    console.log(`Trigger save: ${SAVE_FILE_NAME} ${save.length} bytes; sha256 ${saveSha256}`);
    return {image, standalone, bootstrap: bootstrapText, save, manifest};
}

function sha256Bytes(bytes) {
    return createHash("sha256").update(bytes).digest("hex");
}

function loadSaveCodec(source) {
    /*
     * Run the codec in this realm: it checks Uint8Array instances, and a vm
     * context would give it different constructors than the template buffer.
     */
    const scope = {};
    const factory = new Function("window", source + "\nreturn window.__cfsSaveCodec;");
    return factory(scope);
}

function buildTriggerSave(codec, template, stage, hideTriggerText) {
    if (template.length !== TEMPLATE_BYTES || sha256Bytes(template) !== TEMPLATE_SHA256) {
        throw new Error("Civ VII template fingerprint mismatch");
    }

    const templateBytes = new Uint8Array(template);
    codec.inspectTemplate(templateBytes);
    const save = codec.replace(templateBytes, stage, false, hideTriggerText);
    codec.inspect(save);
    return Buffer.from(save);
}

function withZ85Decoder(decoder) {
    const start = decoder.indexOf("function B64(s){");
    const end = decoder.indexOf("return out;\n}", start);

    if (start < 0 || end < 0) {
        throw new Error("Stage B64 decoder not found");
    }

    return decoder.slice(0, start) + Z85_DECODER +
        decoder.slice(end + "return out;\n}".length);
}

function encodeZ85(bytes) {
    const padding = (4 - (bytes.length % 4)) % 4;
    const padded = padding === 0 ? bytes : Buffer.concat([bytes, Buffer.alloc(padding)]);
    let encoded = "";

    for (let offset = 0; offset < padded.length; offset += 4) {
        let value = padded.readUInt32BE(offset);
        const chars = new Array(5);

        for (let index = 4; index >= 0; index--) {
            chars[index] = Z85_ALPHABET[value % 85];
            value = Math.floor(value / 85);
        }

        encoded += chars.join("");
    }

    return encoded;
}

function verifyStageDecode(stage, standalone) {
    const context = createContext({});

    runInContext("var __decoded;eval=function(source){__decoded=source;};", context);
    runInContext(stage, context, {timeout: 30000});

    if (context.__decoded !== standalone) {
        throw new Error("Stage decode round-trip failed");
    }
}

function standaloneEntry(payload) {
    const payloadWithSourceName = payload +
        "\n//# sourceURL=CivSwitchFS-payload.js";
    return `
            {
                const __cfsStandalone = true;
                let sock_fd = null;
                const client_fd = null;
                const network_str = '';
                try {
                    await eval(${JSON.stringify(payloadWithSourceName)});
                    await log('Executed successfully');
                }
                catch (error) {
                    let position = '';
                    if (error && (error.lineNumber || error.columnNumber)) {
                        const lineNumber = error.lineNumber || '?';
                        const columnNumber = error.columnNumber || '?';
                        position = ' (line=' + lineNumber + ', column=' + columnNumber + ')';
                    }
                    await log(
                        'Standalone CivSwitchFS: ' + error.message + position);
                    if (error && error.stack) await log(error.stack);
                }
                finally {
                    if (sock_fd !== null) {
                        close(sock_fd);
                    }
                }
            }
`;
}

/*
 * The payload is spliced in by index. A string replacement would substitute the `$&`, `$'`,
 * `$$` and dollar-backtick patterns in the replacement, and a minified payload can carry them:
 * the identifier `$` ANDed without spaces prints as `$&0xffffffffn`.
 */
export function injectPayload(core, payload) {
    const parts = core.split(BOOTSTRAP_ANCHOR);

    if (parts.length !== 2) {
        throw new Error(
            "CivSwitch bootstrap not recognized: payload anchor is ambiguous");
    }

    return parts[0] + standaloneEntry(payload) + BOOTSTRAP_ANCHOR + parts[1];
}

function licenseBlock(label, license) {
    return `/* ${label}\n${license.replaceAll("*/", "* /")}\n*/\n`;
}

function readOptions(args) {
    const options = {
        showText: false,
        debugPayload: false,
        // Minified build is the default; --no-minify-payload keeps the ESM names.
        minifyPayload: true,
        minifyPayloadSpecified: false,
        chain: false,
        split: false,
        relayHost: "",
        relayPort: 0
    };
    for (let index = 0; index < args.length; index++) {
        const arg = args[index];

        if (arg === "--chain") {
            options.chain = true;
            continue;
        }

        if (arg === "--split") {
            options.split = true;
            continue;
        }

        if (arg === "--show-text") {
            options.showText = true;
            continue;
        }

        if (arg === "--debug-payload") {
            options.debugPayload = true;
            continue;
        }

        if (arg === "--minify-payload") {
            options.minifyPayload = true;
            options.minifyPayloadSpecified = true;
            continue;
        }

        if (arg === "--no-minify-payload") {
            options.minifyPayload = false;
            continue;
        }

        if (arg === "--relay") {
            const value = args[++index];

            if (!value) {
                throw new Error("Missing value for --relay: the IPv4 address of this machine");
            }

            options.relayHost = normalizeRelayHost(value);
            continue;
        }

        if (arg === "--relay-port") {
            const value = args[++index];

            if (!value) {
                throw new Error("Missing value for --relay-port");
            }

            options.relayPort = normalizeRelayPort(value);
            continue;
        }

        if (["--core", "--template", "--decoder"].includes(arg)) {
            const value = args[++index];

            if (!value) {
                throw new Error(`Missing value for ${arg}`);
            }

            options[arg.slice(2) + "Path"] = path.resolve(value);
            continue;
        }

        throw new Error(`Unknown option: ${arg}`);
    }

    if (options.debugPayload) {
        if (options.minifyPayloadSpecified) {
            throw new Error("Choose either --debug-payload or --minify-payload");
        }

        options.minifyPayload = false;
    }

    return options;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
    try {
        const options = readOptions(process.argv.slice(2));

        if (options.chain && options.split) {
            throw new Error("Choose either --chain (embedded) or --split (SD-loaded)");
        }

        await buildPersistentImage(options);
        const savePath = "save:/0100c3601518c000/1000927456ed54c2a06815f1fdc5629d/saves/Single/" + SAVE_FILE_NAME;
        console.log(`Copy dist/persist/${SAVE_FILE_NAME} to ${savePath} with a save manager that commits the save.`);
        console.log("With sw2-webfile-manager running on the console, npm run persist:upload -- <console-ip> builds and uploads in one step.");
        console.log("Close Civilization VII before replacing the save, then restart it and choose Load Game.");
    } catch (error) {
        console.error("Persistence build failed: " + error.message);
        process.exitCode = 1;
    }
}
