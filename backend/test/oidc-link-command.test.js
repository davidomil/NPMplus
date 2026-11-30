import assert from "node:assert/strict";
import {before, beforeEach, after, test} from "node:test";
import {mkdtemp, writeFile, readFile, stat, chmod, rm} from "node:fs/promises";
import {execFile} from "node:child_process";
import {promisify} from "node:util";
import database from "/app/db.js";
import users from "/app/models/user.js";
import {up as initialSchema} from "/app/migrations/20180618015850_initial.js";
import {up as identitySchema} from "/app/migrations/20261130000001_oidc_identities.js";

const db = database(), exec = promisify(execFile);
let directory, input, plan, receipt;
before(async () => { await initialSchema(db); await identitySchema(db); });
beforeEach(async () => {
  await db("oidc_identity").delete(); await db("user").delete();
  await users.query().insert({id: 1, email: "original@example.test", name: "Original", nickname: "Original",
    avatar: "/original.png", roles: ["admin"], is_deleted: false, is_disabled: false});
  directory = await mkdtemp("/data/link-"); input = directory + "/input.json"; plan = directory + "/plan.json"; receipt = directory + "/receipt.json";
  await writeFile(input, JSON.stringify({version: 1, issuer: "https://identity.example.test/", subject: "existing-subject", group: "proxy-admins", user_id: 1}), {mode: 0o600});
});
after(() => db.destroy());
const command = (mode, input, output) => exec(process.execPath, ["/app/scripts/link-oidc-account.js", mode, input, output], {timeout: 15000});

test("plan and single apply preserve the existing user, deny replay and create exactly one link", async () => {
  const before = await db("user");
  await command("plan", input, plan); assert.equal((await db("oidc_identity")).length, 0);
  assert.equal((await stat(plan)).mode & 0o777, 0o600);
  await command("apply", plan, receipt); assert.equal(JSON.parse(await readFile(receipt)).native_account_unchanged, true);
  await stat(receipt + ".attempted.json");
  await assert.rejects(command("apply", plan, receipt));
  await assert.rejects(command("apply", plan, directory + "/another.json"));
  assert.equal((await db("oidc_identity")).length, 1); assert.deepEqual(await db("user"), before);
});

test("drift, public inputs and pre-existing output are refused before any link attempt", async () => {
  await command("plan", input, plan);
  await db("user").where({id: 1}).update({name: "Changed"});
  await assert.rejects(command("apply", plan, receipt));
  await assert.rejects(stat(receipt + ".attempted.json"), {code: "ENOENT"});
  await chmod(plan, 0o644); await assert.rejects(command("apply", plan, receipt));
  await chmod(plan, 0o600); await db("user").where({id: 1}).update({name: "Original"});
  await writeFile(receipt, "retained-output", {mode: 0o600});
  await assert.rejects(command("apply", plan, receipt)); assert.equal(await readFile(receipt, "utf8"), "retained-output");
  assert.equal((await db("oidc_identity")).length, 0);
  await rm(receipt); await writeFile(receipt + ".attempted.json", "retained-attempt", {mode: 0o600});
  await assert.rejects(command("apply", plan, receipt));
  assert.equal(await readFile(receipt + ".attempted.json", "utf8"), "retained-attempt");
  assert.equal((await db("oidc_identity")).length, 0);
});
