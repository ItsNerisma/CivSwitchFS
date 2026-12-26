// Official kaiHEN SD layout, shared by the console payload and the PC-side
// checker (tools/check-sd.mjs).
//
// The release zip's sdcard/ folder goes to the SD card root. bootstrap.bin
// lives at /kaihen/bootstrap.bin: 20261201.1 only ships it at the zip root
// (copy it there by hand), while newer releases include it as
// sdcard/kaihen/bootstrap.bin. Required files are checked right after
// promotion, before any other stage; optional files only cover R-held hbmenu
// and OunceShell. No size or release-version pinning.
export const SD_MANIFEST = {
    "bootstrap": {path: "/kaihen/bootstrap.bin"},
    "ro": {path: "/kaihen/bin/ro/main"},
    "hen": {path: "/kaihen/bin/hen/main"},
    "game": {path: "/kaihen/bin/game/main"},
    "attach": {path: "/kaihen/bin/attach/subsdk"},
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
    "programs": {path: "/switch/ounceshell/ounceshell.nro", optional: true}
};
