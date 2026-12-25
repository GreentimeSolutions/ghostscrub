import {
  send, methodGuard, handleError, readJson, verifyAccess,
  trialUsedFromRequest, trialCookieHeader,
} from "./_lib.js";

const TRIAL_USED_MESSAGE = "Your free first scrub has been used. To scrub more photos, connect a wallet holding 10,000,000 YOUCOG (the Youcognito community token on Base) for unlimited GhostScrub cleans, or send a voluntary USDC donation on Base and paste the transaction hash.";

// Authorizes a scrub when:
//  1. a 10,000,000 YOUCOG holder pass or a verified >= 1.00 USDC Base donation is supplied, or
//  2. the browser's free first scrub has not been used yet (signed gs_trial cookie absent).
export default async function handler(req, res) {
  if (!methodGuard(req, res, "POST")) return;
  try {
    const body = (await readJson(req)) || {};
    const hasCredential = (typeof body.walletAddress === "string" && body.walletAddress.trim()) || (typeof body.txHash === "string" && body.txHash.trim());
    const trialUsed = trialUsedFromRequest(req);

    if (hasCredential) {
      const access = await verifyAccess(body);
      if (access.authorized) {
        return send(res, 200, { ...access, ok: true, mode: access.method, trialUsed });
      }
      if (!trialUsed) {
        return send(res, 403, { ...access, ok: false, trialUsed, freeTrialAvailable: true, error: (access.reason || "That pass could not be verified.") + " Your free first scrub is still available.", code: access.code || "access_denied" });
      }
      return send(res, 403, { ...access, ok: false, trialUsed, freeTrialAvailable: false, error: access.reason || TRIAL_USED_MESSAGE, code: access.code || "access_denied" });
    }

    if (!trialUsed) {
      res.setHeader("Set-Cookie", trialCookieHeader());
      return send(res, 200, { ok: true, authorized: true, mode: "free-trial", trialUsed: true, freeTrialAvailable: false });
    }

    return send(res, 403, { ok: false, authorized: false, trialUsed: true, freeTrialAvailable: false, error: TRIAL_USED_MESSAGE, code: "free_trial_used" });
  } catch (err) { handleError(res, err); }
}
