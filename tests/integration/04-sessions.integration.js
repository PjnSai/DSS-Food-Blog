// Integration tests: session hijacking.
// The app and database are started once for the whole run in setup.js.
import { expect } from "chai";
import { Browser, newUser, lastResetLinkFor } from "./harness.js";
import { sessionCount, db, base } from "./setup.js";

describe("Session hijacking", function () {
  it("rejects a stolen cookie used with a different User-Agent or network address, and ends the session", async function () {
    for (const change of [{ ua: "Evil/9" }, { ip: "203.0.113.99" }]) {
      const { browser, slug } = await newUser(base, db);
      const thief = browser.clone(change);
      const r = await thief.get(`/profile/${slug}`);
      expect(r.status).to.equal(302);
      expect(r.location).to.equal("/login?integrity=1");
      const victim = await browser.get(`/profile/${slug}`);
      expect(victim.status, "the real owner is signed out too").to.equal(302);
    }
  });

  it("a stolen cookie works only from the same browser and address (control: proves the check is what blocks it)", async function () {
    const { browser, slug } = await newUser(base, db);
    expect((await browser.clone().get(`/profile/${slug}`)).status).to.equal(200);
  });

  it("logout destroys the session on the server: a copied cookie stops working", async function () {
    const { browser, slug } = await newUser(base, db);
    const copy = browser.clone();
    const _csrf = await browser.token(`/profile/${slug}`);
    const out = await browser.post("/logout", { _csrf });
    expect(out.location).to.equal("/login");
    expect((await copy.get(`/profile/${slug}`)).status).to.equal(302);
    expect(await sessionCount(db, "WHERE sess::jsonb ? 'user'")).to.equal(0);
  });

  it("signs out after 15 idle minutes", async function () {
    const { browser, slug } = await newUser(base, db);
    await db.query(`UPDATE "session" SET sess = jsonb_set(sess::jsonb, '{lastActivity}', to_jsonb($1::bigint))::json WHERE sess::jsonb ? 'user'`, [Date.now() - 16 * 60 * 1000]);
    const r = await browser.get(`/profile/${slug}`);
    expect(r.location).to.equal("/login?timeout=1");
  });

  it("ends every session of an account when its password is reset", async function () {
    const { browser, slug, email } = await newUser(base, db);
    const asking = new Browser(base); const _csrf = await asking.token("/forgot-password");
    await asking.post("/forgot-password", { _csrf, email });
    const link = lastResetLinkFor(email);
    const page = new Browser(base); const token = await page.token(link);
    const done = await page.post(link, { _csrf: token, password: "BrandNewPassw0rd!", confirmPassword: "BrandNewPassw0rd!" });
    expect(done.location).to.equal("/login?reset=success");
    expect((await browser.get(`/profile/${slug}`)).status).to.equal(302);
  });
});
