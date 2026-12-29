// Official kaiHEN SD layout, shared by the console payload, the staging tool
// (tools/kaihen.mjs) and the PC-side checker (tools/check-sd.mjs).
//
// The release zip's sdcard/ folder holds the SD tree and is copied to the SD
// card root; it is not a folder on the card. Host tools read bootstrap.bin
// from the release root (releases through 1.0.0 ship it only there); a release
// tree that also contains kaihen/bootstrap.bin under sdcard/ lands it at
// /kaihen/bootstrap.bin on the card. On the card the loader reads
// /kaihen/bootstrap.bin first and still accepts the older
// /kaihen/bin/bootstrap.bin path. Required files are checked right after
// promotion, before any other stage; optional files cover R-held hbmenu,
// shared libraries, crash reports and bundled apps. No size or release-version
// pinning.
export const SD_MANIFEST = {
    "bootstrap": {path: "/kaihen/bootstrap.bin",
        alternates: ["/kaihen/bin/bootstrap.bin"]},
    "ro": {path: "/kaihen/bin/ro/main"},
    "hen": {path: "/kaihen/bin/hen/main"},
    "game": {path: "/kaihen/bin/game/main"},
    "attach": {path: "/kaihen/bin/attach/subsdk"},
    "creport": {path: "/kaihen/bin/creport/rtld", optional: true},
    "system": {path: "/kaihen/system.json", optional: true},
    "lib-ounce": {path: "/kaihen/lib/libounce.so.1", optional: true},
    "lib-stdcpp": {path: "/kaihen/lib/libstdc++.so.6", optional: true},
    "lib-ouncevk": {path: "/kaihen/lib/libouncevk.so.1", optional: true},
    "lib-ouncevk-gl": {path: "/kaihen/lib/libouncevk-gl.so.1", optional: true},
    "lib-vulkan": {path: "/kaihen/lib/libvulkan.so.1", optional: true},
    "lib-egl": {path: "/kaihen/lib/libEGL.so.1", optional: true},
    "lib-glesv2": {path: "/kaihen/lib/libGLESv2.so.2", optional: true},
    "lib-gl": {path: "/kaihen/lib/libGL.so.1", optional: true},
    "hbmenu": {path: "/hbmenu.nro", optional: true},
    "programs": {path: "/switch/ounceshell/ounceshell.nro", optional: true},
    "hpak": {path: "/switch/hpak.nro", optional: true}
};

// Ordered SD paths for one manifest entry: the canonical path first, then older
// locations the loader still accepts.
export function sdItemPaths(item) {
    const paths = [item.path];

    if (Array.isArray(item.alternates)) {
        paths.push(...item.alternates);
    }

    return paths;
}
