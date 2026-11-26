// Shared setup for the integration tests. These are root-level hooks, so they run once for the
// whole run however many test files are loaded: one real app, one database connection.
// Nothing runs unless TEST_DB_NAME is set to a database whose name ends in "_test" (see README).
import fs from "node:fs";
import path from "node:path";
import sinon from "sinon";
import { startApp, resetDatabase } from "./harness.js";

// Set by the hook below and read by the test files (imported bindings stay live).
export let db;
export let base;
let ctx;

const UPLOADS = path.join(process.cwd(), "public", "uploads");
const listUploads = () => fs.existsSync(UPLOADS) ? fs.readdirSync(UPLOADS).filter((f) => f !== ".gitkeep") : [];
let baselineUploads = new Set();   // files that existed before the run: never touched
export const uploadedFiles = () => listUploads().filter((f) => !baselineUploads.has(f));
const removeRunUploads = () => uploadedFiles().forEach((f) => fs.rmSync(path.join(UPLOADS, f), { force: true }));

export const count = async (db, sql, params) => Number((await db.query(sql, params)).rows[0].n);
export const sessionCount = async (db, where = "") => {
  const exists = (await db.query(`SELECT to_regclass('public.session') AS t`)).rows[0].t;
  return exists ? count(db, `SELECT COUNT(*) AS n FROM "session" ${where}`) : 0;
};
export const LOGIN_FAILED_TEXT = /Login failed; invalid email or password/;

before(async function () {
  this.timeout(60000);
  ctx = await startApp(this);
  ({ db, base } = ctx);
  baselineUploads = new Set(listUploads());
  sinon.stub(console, "error"); // the app logs expected failures; keep test output readable
});

after(async function () {
  sinon.restore();
  removeRunUploads();
  if (ctx) { await new Promise((r) => ctx.server.close(r)); await db.end(); }
});

beforeEach(async function () { removeRunUploads(); await resetDatabase(db); });
