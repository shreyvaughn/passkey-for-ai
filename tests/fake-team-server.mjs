#!/usr/bin/env node
// A fake Passkey for AI Team server for tests/run.sh. It implements the member endpoints from
// web/TEAM-SPEC.md (enroll, sync, approvals) on 127.0.0.1 with behavior the tests script:
//
//   node tests/fake-team-server.mjs PORT_FILE     listens on a free port and writes it to PORT_FILE
//
// The signing key is the test key from TEST_SEED (the suite's own key, never a real one).
// Control:  POST /__ctl  with a JSON object merges settings (see `state` below); {"reset":true} restores defaults.
// Inspect:  GET  /__log  returns what the server has seen.
import { createServer } from "node:http";
import { createHash, sign } from "node:crypto";
import { writeFileSync } from "node:fs";
import { issueLicense, privateKeyFromSeed } from "./test-license.mjs";

const seed = process.env.TEST_SEED;
if (!seed) { console.error("fake-team-server: TEST_SEED is not set"); process.exit(1); }
const key = privateKeyFromSeed(seed);

const defaults = () => ({
  team: "tm_faketeam000001",     // the team id, also the license id
  seats: 5,
  license_active: true,           // false: sync returns license null (team inactive)
  license_expires: null,          // unix seconds; null means 30 days from now
  policy: null,                   // policy object; null means the server has none
  policy_version: 1,
  policy_team: null,              // sign the policy for another team id
  bad_sig: false,                 // sign the policy with the wrong message
  sync_delay_ms: 0,
  reject_key: false,              // answer sync and approvals with 401
  enroll_status: 200,             // 200, 402 or 409
  no_approver: false,             // POST /api/team/approvals answers 409 no_approver
  approval: { outcome: "approve", delay_ms: 300 },  // approve | deny | pending (never answers)
});
let state = defaults();
let log;
const resetLog = () => { log = { requests: 0, syncs: 0, sync_batches: [], audit: [], approvals: [], approval_polls: 0, enrolls: [], devices: [] }; };
resetLog();
const approvals = new Map();

const sha256hex = (s) => createHash("sha256").update(s).digest("hex");

function delivery() {
  if (!state.policy) return null;
  const body = JSON.stringify(state.policy);
  const team = state.policy_team ?? state.team;
  const msg = state.bad_sig
    ? `passkey-policy|v1|${team}|${state.policy_version}|${sha256hex(body + "x")}`
    : `passkey-policy|v1|${team}|${state.policy_version}|${sha256hex(body)}`;
  return { team, version: state.policy_version, body, sig: sign(null, Buffer.from(msg), key).toString("base64") };
}

function license() {
  if (!state.license_active) return null;
  const now = Math.floor(Date.now() / 1000);
  return issueLicense(seed, {
    plan: "team", email: "owner@example.com", seats: state.seats, id: state.team,
    expires: state.license_expires ?? now + 30 * 86400, issued: now,
  });
}

function bearer(req) {
  const m = /^Bearer (\S+)$/.exec(req.headers.authorization ?? "");
  return m ? m[1] : null;
}

function readBody(req) {
  return new Promise((resolve) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => { try { resolve(JSON.parse(Buffer.concat(chunks).toString() || "{}")); } catch { resolve({}); } });
  });
}

function send(res, status, obj) {
  res.writeHead(status, { "content-type": "application/json", "cache-control": "no-store" });
  res.end(JSON.stringify(obj));
}

const server = createServer(async (req, res) => {
  const url = new URL(req.url, "http://127.0.0.1");
  const body = req.method === "POST" ? await readBody(req) : {};
  if (url.pathname === "/__ctl") {
    if (body.reset) { state = defaults(); resetLog(); approvals.clear(); }
    else Object.assign(state, body);
    return send(res, 200, { ok: true });
  }
  if (url.pathname === "/__log") return send(res, 200, log);
  log.requests++;
  const token = bearer(req);

  if (req.method === "POST" && url.pathname === "/api/team/enroll") {
    log.enrolls.push({ label: body.label });
    if (!token?.startsWith("pke_")) return send(res, 401, { error: "unauthorized" });
    if (state.enroll_status !== 200) return send(res, state.enroll_status, { error: state.enroll_status === 409 ? "exists" : "seat_limit" });
    return send(res, 200, { member_id: "mem_fake1", key: "pkm_enrolledkey_fake_test_only" });
  }

  if (!token?.startsWith("pkm_") || state.reject_key) return send(res, 401, { error: "unauthorized" });

  if (req.method === "POST" && url.pathname === "/api/team/sync") {
    log.syncs++;
    const lines = Array.isArray(body.audit) ? body.audit : [];
    log.sync_batches.push(lines.length);
    log.audit.push(...lines.map((l) => l.line));
    log.devices.push(body.device);
    const reply = () => send(res, 200, {
      license: license(),
      policy: body.policy_version === state.policy_version ? null : delivery(),
      member: { id: "mem_fake1", label: "fake", approver: false },
      team: { status: state.license_active ? "active" : "inactive", seats: state.seats },
      server_time: Math.floor(Date.now() / 1000),
    });
    return state.sync_delay_ms ? setTimeout(reply, state.sync_delay_ms) : reply();
  }

  if (req.method === "POST" && url.pathname === "/api/team/approvals") {
    log.approvals.push({ what: body.what, rules: body.rules, channel: body.channel, session: body.session, device: body.device });
    if (state.no_approver) return send(res, 409, { error: "no_approver" });
    const id = "apr_" + (approvals.size + 1);
    approvals.set(id, Date.now());
    return send(res, 200, { id, expires_at: Math.floor(Date.now() / 1000) + 60, approvers: 1 });
  }

  const m = /^\/api\/team\/approvals\/([A-Za-z0-9_-]+)$/.exec(url.pathname);
  if (req.method === "GET" && m) {
    log.approval_polls++;
    const created = approvals.get(m[1]);
    if (created === undefined) return send(res, 404, { error: "not_found" });
    const { outcome, delay_ms } = state.approval;
    if (outcome === "pending" || Date.now() - created < delay_ms) return send(res, 200, { status: "pending", by: null });
    return send(res, 200, { status: outcome === "approve" ? "approved" : "denied", by: "Test Phone" });
  }

  send(res, 404, { error: "not_found" });
});

server.listen(0, "127.0.0.1", () => {
  writeFileSync(process.argv[2], String(server.address().port));
});
