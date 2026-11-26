// Clean-up of expired and old data, and of upload files no recipe uses.
import { expect } from "chai";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { removeExpiredRows, removeOrphanUploads, runMaintenance } from "../../utils/maintenance.js";
import { RETENTION, ACCOUNT_LIMITS } from "../../config/securityLimits.js";

const DAY = 24 * 60 * 60 * 1000;
const name = (n) => `recipe_0000000${n}-aaaa-bbbb-cccc-dddddddddddd.upload.png`;

describe("Data clean-up", function () {
  it("deletes expired codes, clears expired reset links and removes logs past their retention", async function () {
    const seen = [];
    const db = { query: async (sql, params) => { seen.push({ sql, params }); return { rowCount: 1 }; } };
    const counts = await removeExpiredRows(db, { otpLogsDays: 180, securityEventsDays: 180 });
    const sql = seen.map((q) => q.sql).join("\n");
    expect(sql).to.match(/DELETE FROM otps WHERE otp_expires < NOW\(\)/);
    expect(sql).to.match(/reset_token = NULL, reset_token_expiry = NULL WHERE reset_token_expiry < NOW\(\)/);
    expect(seen.find((q) => /FROM otp_logs/.test(q.sql)).params).to.deep.equal([180]);
    expect(seen.find((q) => /FROM security_events/.test(q.sql)).params).to.deep.equal([180]);
    expect(counts).to.deep.equal({ otps: 1, resetLinks: 1, otpLogs: 1, securityEvents: 1 });
  });

  it("keeps security logs for at least 6 months (NCSC) and longer than the windows that read them", function () {
    expect(RETENTION.securityEventsDays).to.be.at.least(180);
    expect(RETENTION.otpLogsDays * DAY).to.be.above(ACCOUNT_LIMITS.otp.lockWindowMs);
    expect(RETENTION.otpLogsDays * DAY).to.be.above(ACCOUNT_LIMITS.otp.resendWindowMs);
  });

  describe("unused upload files", function () {
    let dir;
    const now = Date.now();
    const make = (file, ageMs) => {
      const p = path.join(dir, file);
      fs.writeFileSync(p, "x");
      const t = (now - ageMs) / 1000;
      fs.utimesSync(p, t, t);
    };
    beforeEach(function () { dir = fs.mkdtempSync(path.join(os.tmpdir(), "uploads-")); });
    afterEach(function () { fs.rmSync(dir, { recursive: true, force: true }); });

    it("removes only old files that no recipe uses, and never files the app did not create", async function () {
      make(name(1), 2 * DAY);            // old, unused -> removed
      make(name(2), 2 * DAY);            // old, main image -> kept
      make(name(3), 2 * DAY);            // old, extra image -> kept
      make(name(4), 60 * 1000);          // new, unused (a save in progress) -> kept
      make("recipe_0000005-aaaa-bbbb-cccc-dddddddddddd.upload", 2 * DAY); // half-finished upload, malformed id -> kept
      make("seed-photo.jpg", 2 * DAY);   // not an upload name -> kept
      make(name(6).replace(".png", ""), 2 * DAY); // .upload left by a crash mid-upload -> removed
      const db = { query: async () => ({ rows: [{ name: name(2) }, { name: name(3) }, { name: null }] }) };

      const removed = await removeOrphanUploads(db, dir, { maxAgeMs: DAY, now });
      expect(removed.sort()).to.deep.equal([name(1), name(6).replace(".png", "")].sort());
      expect(fs.readdirSync(dir).sort()).to.deep.equal(
        [name(2), name(3), name(4), "recipe_0000005-aaaa-bbbb-cccc-dddddddddddd.upload", "seed-photo.jpg"].sort());
    });

    it("does not ask the database when nothing is old enough, and copes with a missing folder", async function () {
      make(name(1), 1000);
      let asked = false;
      const db = { query: async () => { asked = true; return { rows: [] }; } };
      expect(await removeOrphanUploads(db, dir, { maxAgeMs: DAY, now })).to.deep.equal([]);
      expect(asked).to.equal(false);
      expect(await removeOrphanUploads(db, path.join(dir, "missing"), { maxAgeMs: DAY, now })).to.deep.equal([]);
    });
  });

  it("reports a failed clean-up instead of throwing, so the app keeps running", async function () {
    const db = { query: async () => { throw new Error("db down"); } };
    const logged = [];
    const original = console.error; console.error = (...args) => logged.push(args.join(" "));
    try { await runMaintenance(db, os.tmpdir()); } finally { console.error = original; }
    expect(logged).to.have.length(1);
    expect(logged[0]).to.match(/Clean-up failed: db down/);
  });
});
