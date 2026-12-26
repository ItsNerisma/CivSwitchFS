// CivSwitchFS-kaihen payload version shown in the log banner.
//
// Bump it when the chain changes enough that a console log or a release
// name has to tell two builds apart. The SD contract is read directly from
// the official kaiHEN layout (SD_MANIFEST in kaihen/state.mjs); no release
// descriptor carries or checks this version.
export const PAYLOAD_VERSION = 7;
