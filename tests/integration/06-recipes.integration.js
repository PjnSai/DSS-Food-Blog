// Integration tests: recipes, uploads and access control.
// The app and database are started once for the whole run in setup.js.
import fs from "node:fs";
import { expect } from "chai";
import { Browser, newUser, PNG, recipeForm } from "./harness.js";
import { SIZE_LIMITS } from "../../config/securityLimits.js";
import { count, uploadedFiles, db, base } from "./setup.js";

describe("Recipes, uploads and access control", function () {
  const submit = async (browser, overrides, opts) => {
    const token = await browser.token("/submit");
    return browser.request("POST", "/submit-recipe", { multipart: recipeForm(token, overrides, opts) });
  };

  it("creates a recipe with an image; the file is stored under a random name with a safe extension", async function () {
    const { browser } = await newUser(base, db);
    const before = uploadedFiles();
    const r = await submit(browser, { title: "Plain Pie" });
    expect(r.location).to.equal("/browse");
    const added = uploadedFiles().filter((f) => !before.includes(f));
    expect(added).to.have.length(1);
    expect(added[0]).to.match(/^recipe_[0-9a-f-]{36}\.upload\.png$/);
    const served = await new Browser(base).get(`/uploads/${added[0]}`);
    expect(served.status).to.equal(200);
    expect(served.headers.get("x-content-type-options")).to.equal("nosniff");
    expect(served.headers.get("content-type")).to.match(/^image\/png/);
  });

  it("refuses a non-image dressed as an image (wrong signature) and cleans it up", async function () {
    const { browser } = await newUser(base, db);
    const before = uploadedFiles().length;
    const r = await submit(browser, {}, { image: Buffer.from("<script>alert(1)</script>"), mime: "image/png" });
    expect(r.status).to.equal(400);
    expect(uploadedFiles().length).to.equal(before);
    expect(await count(db, "SELECT COUNT(*) AS n FROM recipes")).to.equal(0);
  });

  it("refuses a disallowed type (SVG), an image whose declared and real types differ, and a missing image", async function () {
    const { browser } = await newUser(base, db);
    expect((await submit(browser, {}, { image: Buffer.from("<svg onload=alert(1)>"), mime: "image/svg+xml" })).status).to.equal(400);
    expect((await submit(browser, {}, { image: PNG, mime: "image/jpeg" })).status).to.equal(400);
    expect((await submit(browser, {}, { image: null })).text).to.match(/main image is required/i);
    expect(uploadedFiles()).to.have.length(0);
  });

  it("refuses a tiny image that claims huge dimensions (decompression bomb) and keeps no file", async function () {
    const { browser } = await newUser(base, db);
    const bomb = Buffer.from(PNG);
    bomb.writeUInt32BE(60000, 16); // width in the PNG header
    bomb.writeUInt32BE(60000, 20); // height
    const r = await submit(browser, {}, { image: bomb });
    expect(r.status).to.equal(400);
    expect(r.text).to.match(/dimensions are missing or too large/);
    expect(uploadedFiles()).to.have.length(0);
    expect(await count(db, "SELECT COUNT(*) AS n FROM recipes")).to.equal(0);
  });

  it("refuses an image one byte over the size limit with 413 and keeps no partial file", async function () {
    const { browser } = await newUser(base, db);
    const big = Buffer.concat([PNG, Buffer.alloc(SIZE_LIMITS.imageBytes - PNG.length + 1)]);
    const r = await submit(browser, {}, { image: big });
    expect(r.status).to.equal(413);
    expect(uploadedFiles()).to.have.length(0);
  });

  it("validates numbers strictly and never shows database error text to the user", async function () {
    const { browser } = await newUser(base, db);
    for (const bad of ["1e3", "0x10", "-5", "0", "12abc", "100001", ""]) {
      const r = await submit(browser, { prep_time: bad });
      expect(r.status, `prep_time=${bad}`).to.equal(400);
      expect(r.text).to.match(/whole number from 1 to 100000/);
    }
    const nul = await submit(browser, { title: "Bad\u0000Title" });
    expect(nul.status).to.equal(400);
    expect(nul.text).to.match(/invalid characters/);
    expect(nul.text).to.not.match(/byte sequence|UTF8|postgres/i);
    expect(uploadedFiles()).to.have.length(0);
  });

  it("keeps the CSRF token and shows the error when a submission fails (the form still works afterwards)", async function () {
    const { browser } = await newUser(base, db);
    const bad = await submit(browser, { prep_time: "x" });
    const token = /name="_csrf" value="([^"]+)"/.exec(bad.text)?.[1];
    expect(token).to.have.length.above(30);
    const good = await browser.request("POST", "/submit-recipe", { multipart: recipeForm(token) });
    expect(good.status).to.equal(302);
  });

  it("shows scripts, markup and quotes in titles, steps, comments and search terms as plain text (XSS)", async function () {
    const { browser } = await newUser(base, db);
    const evil = `<script>alert(1)</script>`;
    const attr = `"><img src=x onerror=alert(2)>`;
    await submit(browser, { title: evil, description: attr, ingredient: attr, step: evil });
    const recipe = await new Browser(base).get("/recipe/1");
    for (const page of [recipe, await new Browser(base).get("/browse"), await new Browser(base).get("/")]) {
      expect(page.text).to.not.contain("<script>alert(1)");
      expect(page.text).to.not.contain("<img src=x");
    }
    expect(recipe.text).to.contain("&lt;script&gt;alert(1)&lt;/script&gt;");
    const edit = await browser.get("/recipe/1/edit");
    expect(edit.text).to.not.contain("<img src=x");
    const _csrf = await browser.token("/recipe/1");
    await browser.post("/recipe/1/comments", { _csrf, comment: `<script>alert(3)</script> & "quotes"` });
    const withComment = (await browser.get("/recipe/1")).text;
    expect(withComment).to.not.contain("<script>alert(3)");
    expect(withComment).to.contain("&lt;script&gt;alert(3)");
    const search = await new Browser(base).get(`/browse?q=${encodeURIComponent(attr)}`);
    expect(search.text).to.not.contain("<img src=x");
  });

  it("only the owner can edit or delete; other users and visitors cannot, and nothing is left on disk", async function () {
    const owner = await newUser(base, db), other = await newUser(base, db);
    await submit(owner.browser, { title: "Mine" });
    const files = uploadedFiles();
    expect((await other.browser.get("/recipe/1/edit")).status).to.equal(403);
    const token = await other.browser.token("/submit");
    const edit = await other.browser.request("POST", "/recipe/1/edit", { multipart: recipeForm(token, { title: "Hijacked" }) });
    expect(edit.status).to.equal(403);
    expect(uploadedFiles(), "the other user's upload was removed").to.deep.equal(files);
    const del = await other.browser.post("/recipe/1/delete", { _csrf: token });
    expect(del.status).to.equal(403);
    expect((await db.query("SELECT title FROM recipes")).rows[0].title).to.equal("Mine");
    const visitor = new Browser(base);
    for (const p of ["/submit", "/profile/" + owner.slug]) expect((await visitor.get(p)).location, p).to.equal("/login");
    const othersProfile = await other.browser.get("/profile/" + owner.slug);
    expect(othersProfile.location, "a logged-in user cannot open another user's profile").to.equal("/login");
    expect(othersProfile.text).to.not.contain(owner.email);
    expect((await visitor.post("/recipe/1/delete", {})).status, "no session, no token").to.equal(403);
  });

  it("edits keep at most the allowed number of extra images, delete only the owner's own images, and remove replaced files", async function () {
    const { browser } = await newUser(base, db);
    await submit(browser, {});
    const recipe0 = (await db.query("SELECT main_image FROM recipes")).rows[0];
    const token = await browser.token("/recipe/1/edit");
    const f = recipeForm(token, { title: "Edited" });
    f.append("delete_images[]", "../../index.js");
    f.append("extra_images", new Blob([PNG], { type: "image/png" }), "e.png");
    const ok = await browser.request("POST", "/recipe/1/edit", { multipart: f });
    expect(ok.status).to.equal(302);
    expect(fs.existsSync("index.js"), "path traversal in delete_images did nothing").to.be.true;
    const f2 = recipeForm(token);
    f2.set("main_image", new Blob([PNG], { type: "image/png" }), "new.png");
    await browser.request("POST", "/recipe/1/edit", { multipart: f2 });
    expect(uploadedFiles(), "old main image file removed after replacement").to.not.contain(recipe0.main_image);
    const g = recipeForm(token);
    for (let i = 0; i < SIZE_LIMITS.extraImages + 1; i++) g.append("extra_images", new Blob([PNG], { type: "image/png" }), `e${i}.png`);
    const filesBefore = uploadedFiles().length;
    const tooMany = await browser.request("POST", "/recipe/1/edit", { multipart: g });
    expect(tooMany.status).to.equal(400);
    expect(uploadedFiles().length, "rejected upload leaves nothing").to.equal(filesBefore);
  });

  it("deleting a recipe removes its images and its comments", async function () {
    const { browser } = await newUser(base, db);
    await submit(browser, {});
    const _csrf = await browser.token("/recipe/1");
    await browser.post("/recipe/1/comments", { _csrf, comment: "nice" });
    expect((await browser.post("/recipe/1/delete", { _csrf })).location).to.equal("/browse");
    expect(uploadedFiles()).to.have.length(0);
    expect(await count(db, "SELECT COUNT(*) AS n FROM comments")).to.equal(0);
  });

  it("saves only validated lists and known tags", async function () {
    const { browser } = await newUser(base, db);
    const token = await browser.token("/submit");
    const f = recipeForm(token);
    f.append("ingredients[]", ""); f.append("ingredients[]", "   "); f.append("tags[]", "vegan"); f.append("tags[]", "<script>"); f.append("tags[]", "vegan");
    await browser.request("POST", "/submit-recipe", { multipart: f });
    const row = (await db.query("SELECT ingredients, tags FROM recipes")).rows[0];
    expect(row.ingredients).to.deep.equal(["flour"]);
    expect(row.tags).to.deep.equal(["vegan"]);
  });

  it("embeds only canonical YouTube addresses; anything else is refused on save and never shown", async function () {
    const { browser } = await newUser(base, db);
    expect((await submit(browser, { video: "https://evil.example/x" })).status).to.equal(400);
    expect((await submit(browser, { video: "javascript:alert(1)" })).status).to.equal(400);
    expect((await submit(browser, { video: "https://youtu.be/dQw4w9WgXcQ?si=1" })).status).to.equal(302);
    expect((await new Browser(base).get("/recipe/1")).text).to.contain('src="https://www.youtube.com/embed/dQw4w9WgXcQ"');
    await db.query("UPDATE recipes SET video_url = $1", ['"><script>alert(1)</script>']);
    const page = await new Browser(base).get("/recipe/1");
    expect(page.text).to.not.contain("<iframe").and.to.not.contain("<script>alert(1)");
  });
});
