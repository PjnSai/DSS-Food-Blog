// Per-account limits: the same user cannot get more by changing address, and the daily
// recipe quota is checked before any file is written.
import { expect } from "chai";
import { accountKey, createRateLimiter, clientKey } from "../../middleware/rateLimit.js";
import { ACCOUNT_LIMITS, RATE_LIMITS } from "../../config/securityLimits.js";

const fakeRes = () => ({
  headers: {}, code: 200, body: null,
  set(k, v) { this.headers[k] = v; }, status(c) { this.code = c; return this; }, send(b) { this.body = b; return this; },
});

describe("Per-account rate limits", function () {
  let pagesRouter, dailyRecipeQuota, db;

  before(async function () {
    process.env.ENCRYPTION_KEY ||= "0".repeat(64);
    process.env.PEPPER ||= "test-pepper-value";
    const pages = await import("../../routes/pages.js");
    pagesRouter = pages.default;
    dailyRecipeQuota = pages.dailyRecipeQuota;
    db = (await import("../../db/connect.js")).db;
  });

  it("keys a logged-in request by account and an anonymous one by address", function () {
    expect(accountKey({ ip: "203.0.113.1", session: { user: { id: 7, slug: "ann-b-1a2b" } } })).to.equal("account:7:ann-b-1a2b");
    expect(accountKey({ ip: "203.0.113.1", session: {} })).to.equal(clientKey("203.0.113.1"));
  });

  it("refuses an account over the limit even when every request comes from a new address", function () {
    const limiter = createRateLimiter({ name: "t", windowMs: 60000, max: 2, key: accountKey });
    const user = { id: 1, slug: "a-1" };
    const results = ["198.51.100.1", "198.51.100.2", "198.51.100.3"].map((ip) => {
      const res = fakeRes(); let passed = false;
      limiter({ ip, session: { user } }, res, () => { passed = true; });
      return passed ? 200 : res.code;
    });
    expect(results).to.deep.equal([200, 200, 429]);
  });

  const handlers = (method, path) =>
    pagesRouter.stack.find((l) => l.route && l.route.path === path && l.route.methods[method]).route.stack.map((h) => h.name);

  for (const [method, path] of [
    ["post", "/submit-recipe"], ["post", "/recipe/:id/edit"], ["post", "/recipe/:id/delete"],
    ["post", "/recipe/:id/comments"], ["post", "/recipe/:id/comments/:commentId/delete"],
  ]) {
    it(`${method.toUpperCase()} ${path} has an address limit and an account limit, after the login check`, function () {
      const names = handlers(method, path);
      expect(names.filter((n) => n === "rateLimiter")).to.have.length(2);
      expect(names.indexOf("ensureAuthenticated")).to.be.below(names.lastIndexOf("rateLimiter"));
    });
  }

  it("checks the daily recipe quota before the upload is read", function () {
    const names = handlers("post", "/submit-recipe");
    expect(names).to.include("dailyRecipeQuota");
    expect(names.indexOf("dailyRecipeQuota")).to.be.below(names.indexOf("uploadAndValidateCsrf"));
  });

  it("gives comment deletes their own limit, not the recipe-write one", function () {
    expect(RATE_LIMITS.commentDelete.name).to.not.equal(RATE_LIMITS.recipeWrite.name);
  });

  describe("daily recipe quota", function () {
    let original;
    beforeEach(function () { original = db.query; });
    afterEach(function () { db.query = original; });

    const run = async (count) => {
      const seen = [];
      db.query = async (sql, params) => { seen.push({ sql, params }); return { rows: [{ n: String(count) }] }; };
      const res = fakeRes(); let passed = false;
      await dailyRecipeQuota({ session: { user: { id: 42 } } }, res, () => { passed = true; });
      return { passed, res, seen };
    };

    it("lets the account add a recipe below the limit, counting only its own last 24 hours", async function () {
      const { passed, seen } = await run(ACCOUNT_LIMITS.recipes.perDay - 1);
      expect(passed).to.equal(true);
      expect(seen[0].params).to.deep.equal([42]);
      expect(seen[0].sql).to.match(/user_id = \$1/).and.match(/24 hours/);
    });

    it("answers 429 at the limit without going on to the upload", async function () {
      const { passed, res } = await run(ACCOUNT_LIMITS.recipes.perDay);
      expect(passed).to.equal(false);
      expect(res.code).to.equal(429);
    });

    it("passes a database error on instead of letting the request through", async function () {
      db.query = async () => { throw new Error("db down"); };
      let passedWith;
      await dailyRecipeQuota({ session: { user: { id: 1 } } }, fakeRes(), (err) => { passedWith = err; });
      expect(passedWith).to.be.instanceOf(Error);
    });
  });
});
