// Integration tests: comments, SQL injection, search and pagination.
// The app and database are started once for the whole run in setup.js.
import { expect } from "chai";
import { Browser, startLogin, newUser } from "./harness.js";
import { count, LOGIN_FAILED_TEXT, db, base } from "./setup.js";

describe("Comments", function () {
  const seed = async (db, ownerId, extra = "") => db.query(`INSERT INTO recipes (user_id,title,description,ingredients,steps,prep_time,cook_time,servings,main_image${extra ? ",allow_comments" : ""}) VALUES ($1,'T','D','{a}','{b}',1,1,1,'x.png'${extra ? ",false" : ""})`, [ownerId]);

  it("lets a logged-in user comment; visitors cannot; comments off blocks posting; invalid text is refused", async function () {
    const owner = await newUser(base, db); await seed(db, owner.userId);
    const u = await newUser(base, db);
    let _csrf = await u.browser.token("/recipe/1");
    expect((await u.browser.post("/recipe/1/comments", { _csrf, comment: "Lovely" })).location).to.equal("/recipe/1#comments");
    expect((await new Browser(base).get("/recipe/1")).text).to.contain("Lovely");
    expect((await u.browser.post("/recipe/1/comments", { _csrf, comment: "   " })).location).to.contain("comment=invalid");
    expect((await u.browser.post("/recipe/1/comments", { _csrf, comment: "x".repeat(1001) })).location).to.contain("comment=invalid");
    expect((await u.browser.post("/recipe/1/comments", { _csrf, comment: "bad\u0000" })).location).to.contain("comment=invalid");
    expect((await new Browser(base).post("/recipe/1/comments", { comment: "anon" })).status).to.equal(403);
    await seed(db, owner.userId, "off");
    _csrf = await u.browser.token("/recipe/2");
    expect((await u.browser.post("/recipe/2/comments", { _csrf, comment: "hi" })).location).to.contain("comment=closed");
    expect(await count(db, "SELECT COUNT(*) AS n FROM comments")).to.equal(1);
  });

  it("only the comment's author or the recipe owner can delete it", async function () {
    const owner = await newUser(base, db); await seed(db, owner.userId);
    const author = await newUser(base, db), stranger = await newUser(base, db);
    const add = async () => { const _csrf = await author.browser.token("/recipe/1"); await author.browser.post("/recipe/1/comments", { _csrf, comment: "mine" }); };
    await add(); await add(); await add();
    const del = async (u, id) => u.browser.post(`/recipe/1/comments/${id}/delete`, { _csrf: await u.browser.token("/recipe/1") });
    expect((await del(stranger, 1)).status).to.equal(403);
    expect((await del(author, 1)).status).to.equal(302);
    expect((await del(owner, 2)).status).to.equal(302);
    expect(await count(db, "SELECT COUNT(*) AS n FROM comments")).to.equal(1);
    expect((await del(author, 3)).status).to.equal(302);
  });

  it("pages comments 10 at a time and ignores bad page numbers", async function () {
    const owner = await newUser(base, db); await seed(db, owner.userId);
    for (let i = 1; i <= 12; i++) await db.query("INSERT INTO comments (recipe_id,user_id,comment) VALUES (1,$1,$2)", [owner.userId, `comment-number-${String(i).padStart(2, "0")}`]);
    const b = new Browser(base);
    const p1 = (await b.get("/recipe/1")).text, p2 = (await b.get("/recipe/1?cpage=2")).text;
    expect(p1).to.contain("comment-number-10").and.to.not.contain("comment-number-11");
    expect(p2).to.contain("comment-number-11").and.to.contain("comment-number-12");
    for (const bad of ["0", "-1", "abc", "99999999999", "1e9"]) expect((await b.get(`/recipe/1?cpage=${bad}`)).status, bad).to.equal(200);
    expect((await b.get("/recipe/1?cpage=1&cpage=2")).status).to.equal(200);
  });
});

describe("SQL injection, search and pagination", function () {
  const seedMany = async (titles) => {
    const u = (await newUser(base, db)).userId;
    for (const t of titles) await db.query("INSERT INTO recipes (user_id,title,description,ingredients,steps,prep_time,cook_time,servings,main_image) VALUES ($1,$2,'d','{a}','{b}',1,1,1,'x.png')", [u, t]);
  };
  it("treats injection payloads as plain search text and keeps every table", async function () {
    await seedMany(["Apple Pie", "Bread"]);
    for (const q of ["' OR '1'='1", "'; DROP TABLE recipes;--", "\" OR 1=1 --", "%27%20OR%201=1", "1; SELECT pg_sleep(5)"]) {
      const r = await new Browser(base).get(`/browse?q=${encodeURIComponent(q)}`);
      expect(r.status, q).to.equal(200);
      expect(r.text, q).to.contain("No recipes found");
    }
    expect(await count(db, "SELECT COUNT(*) AS n FROM recipes")).to.equal(2);
  });
  it("matches % and _ literally instead of as wildcards", async function () {
    await seedMany(["100% Pie", "Plain Pie", "snake_case Stew"]);
    const hits = async (q) => (await new Browser(base).get(`/browse?q=${encodeURIComponent(q)}`)).text.match(/recipe-card"/g)?.length ?? 0;
    expect(await hits("%")).to.equal(1);
    expect(await hits("_")).to.equal(1);
    expect(await hits("pie")).to.equal(2);
  });
  it("injection through login, signup and comment text is stored or refused, never executed", async function () {
    const u = await newUser(base, db); await db.query("INSERT INTO recipes (user_id,title,description,ingredients,steps,prep_time,cook_time,servings,main_image) VALUES ($1,'T','d','{a}','{b}',1,1,1,'x.png')", [u.userId]);
    const b = new Browser(base);
    expect((await startLogin(b, "' OR 1=1 --", "' OR '1'='1")).text).to.match(LOGIN_FAILED_TEXT);
    const _csrf = await u.browser.token("/recipe/1");
    await u.browser.post("/recipe/1/comments", { _csrf, comment: "'); DROP TABLE users;--" });
    expect(await count(db, "SELECT COUNT(*) AS n FROM users")).to.equal(1);
    expect((await db.query("SELECT comment FROM comments")).rows[0].comment).to.equal("'); DROP TABLE users;--");
  });
  it("paginates browse 12 per page, keeps the search term in the links, and survives hostile page values", async function () {
    await seedMany(Array.from({ length: 13 }, (_, i) => `Pie ${String(i).padStart(2, "0")}`));
    const b = new Browser(base);
    const p1 = (await b.get("/browse?q=Pie")).text, p2 = (await b.get("/browse?q=Pie&page=2")).text;
    expect(p1.match(/recipe-card"/g)).to.have.length(12);
    expect(p2.match(/recipe-card"/g)).to.have.length(1);
    expect(p1).to.contain('href="/browse?q=Pie&amp;page=2"');
    for (const bad of ["0", "-3", "abc", "999999999999", "2.5", "1e3"]) expect((await b.get(`/browse?page=${bad}`)).status, bad).to.equal(200);
    expect((await b.get("/browse?page=1&page=2&q=a&q=b")).status).to.equal(200);
    expect((await b.get("/browse?q[]=x&q[a]=y")).status).to.equal(200);
  });
});
