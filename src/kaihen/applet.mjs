// kaiHEN port — clean application exit through the SDK's own
// nn::oe::ExitApplication entry.
//
// Adapted from CivSwitchNativeLoader's src/native-launch/applet.mjs (GPL-2.0).
// Measured on console (firmware 23.0.1, Civilization VII 1.0.0): the game's
// SDK initialized applet state at startup (nn::oe::Initialize). Its
// GetSelfController cache at sdk_base+0xB39DA8 holds the app's
// IApplicationProxy-derived ISelfController proxy, and nn::oe::ExitApplication
// at sdk_base+0x3C5E80 locks its mutex, calls nn::am::GetSelfController(), sends
// ISelfController::Exit (command 0) on the game's existing appletOE domain
// session, and sleeps forever on success while AM terminates the process.
//
// Opening appletOE again is not an option: the single session is already held
// by the game, so a second sm lookup fails with 0x615 (OutOfSessions). This
// SDK entry is the path the game itself links for a clean exit.
//
// The entry is verified by its first 16 instruction bytes before the call, and
// the GetSelfController cache is checked non-null: a null cache would make the
// SDK call fail and abort the process through nn::diag.

import runtime from "../core/runtime.mjs";
import {khLog, hex, check, verifySdkCode} from "./state.mjs";

const {call_rop, read64} = runtime;

const SDK_BASE_LIMIT = 0x2000000n;
const OE_EXIT_APPLICATION_OFFSET = 0x3c5e80n;
const OE_EXIT_APPLICATION_BYTES = "fd7bbea9f30b00f9fd030091c03f00f0";
const GET_SELF_CONTROLLER_GLOBAL = 0xb39da8n;

/**
 * Ask AM to close the running application cleanly through the SDK's own
 * nn::oe::ExitApplication. `beforeExit` optionally runs after the SDK stub and
 * cache are verified, immediately before the exit request. On success the SDK
 * entry sleeps forever inside the call and never returns; a return means the
 * request did not happen as expected.
 *
 * @param {object} context Chain context.
 * @param {object} [options] `beforeExit` async hook run before the exit call.
 * @returns {Promise<never>} Never returns on success.
 */
export async function requestCleanApplicationExit(context, options = {}) {
    check(context, "requestCleanApplicationExit needs a chain context");

    const beforeExit = options.beforeExit || (async () => {});
    const sdkBase = BigInt(sdk_base);

    check(sdkBase > 0n && sdkBase < (1n << 40n),
          "sdk_base is not a plausible game SDK address: " + hex(sdkBase));

    verifySdkCode(OE_EXIT_APPLICATION_OFFSET, OE_EXIT_APPLICATION_BYTES,
                  "nn::oe::ExitApplication");

    const selfController = read64(sdkBase + GET_SELF_CONTROLLER_GLOBAL);

    check(selfController >= sdkBase && selfController < sdkBase + SDK_BASE_LIMIT,
          "the SDK GetSelfController cache is not initialized (" + hex(selfController) +
        "): the game did not initialize its applet state");

    await khLog("SDK clean exit ready: GetSelfController cache " +
        hex(selfController) + ".");
    await beforeExit();
    await khLog("Calling nn::oe::ExitApplication (ISelfController Exit, clean close).");

    const result = call_rop(sdkBase + OE_EXIT_APPLICATION_OFFSET);

    await khLog("nn::oe::ExitApplication returned " + hex(BigInt(result)) +
        ": the game is still running.");
    throw new Error("nn::oe::ExitApplication returned unexpectedly: " +
        hex(BigInt(result)));
}
