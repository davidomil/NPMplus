import assert from "node:assert/strict";
import { before, beforeEach, after, test } from "node:test";
import { promisify } from "node:util";
import { execFile } from "node:child_process";
import database from "/app/db.js";
import users from "/app/models/user.js";
import permissions from "/app/models/user_permission.js";
import { up as initialSchema } from "/app/migrations/20180618015850_initial.js";
import { OidcAccounts } from "../internal/oidc-accounts.js";
import { up as identitySchema } from "../migrations/20261130000001_oidc_identities.js";

const db = database();
const issuer = "https://auth.example.test/application/o/npmplus/";
const group = "npmplus-admins";
const accounts = new OidcAccounts({ database: db, users, permissions, issuer, group });
const claims = (sub = "new-subject") => ({ iss: issuer, sub, groups: [group], email: "new@example.test" });
const run = promisify(execFile);

before(async () => { await initialSchema(db); await identitySchema(db); });
beforeEach(async () => {
	await db("oidc_identity").delete(); await db("user_permission").delete(); await db("auth").delete(); await db("user").delete();
	await users.query().insert({ id: 1, email: "original@example.test", name: "Original administrator", nickname: "Original",
		avatar: "/original.png", roles: ["admin"], is_deleted: false, is_disabled: false });
	await db("auth").insert({ created_on: "2026-01-01", modified_on: "2026-01-01", user_id: 1,
		type: "password", secret: "original-private-fixture-hash", meta: "{}" });
});
after(() => db.destroy());

test("explicit immutable existing-account link preserves the complete original user and password rows", async () => {
	const original = await users.query().findById(1), auth = await db("auth");
	await accounts.linkExisting(claims("original-subject"), 1);
	const result = await accounts.resolve({ ...claims("original-subject"), email: "different@example.test" });
	assert.deepEqual(result, original); assert.deepEqual(await db("auth"), auth);
	assert.equal((await db("user")).length, 1);
});

test("first admitted identity gets its own native administrator and complete permissions without password auth", async () => {
	const user = await accounts.resolve(claims());
	assert.notEqual(user.id, 1); assert.deepEqual(user.roles, ["admin"]);
	assert.equal(user.email, "new@example.test");
	const row = await permissions.query().where({ user_id: user.id }).first();
	assert.equal(row.visibility, "all");
	for (const key of ["proxy_hosts", "redirection_hosts", "dead_hosts", "streams", "access_lists", "certificates"]) assert.equal(row[key], "manage");
	assert.equal((await db("auth")).length, 1);
});

test("group denial and wrong issuer fail before any new account or identity", async () => {
	for (const changed of [{ groups: [] }, { groups: group }, { groups: ["services"] }, { iss: "https://wrong.example/" }, { sub: "" }]) {
		await assert.rejects(accounts.resolve({ ...claims(), ...changed }));
	}
	assert.equal((await db("user")).length, 1); assert.equal((await db("oidc_identity")).length, 0);
});

test("email is never used to adopt an existing local account", async () => {
	await assert.rejects(accounts.resolve({ ...claims(), email: "ORIGINAL@example.test" }), /explicit identity linking/);
	assert.equal((await db("user")).length, 1); assert.equal((await db("oidc_identity")).length, 0);
});

test("missing email prevents creation but an immutable linked account does not need email afterward", async () => {
	await assert.rejects(accounts.resolve({ ...claims(), email: undefined }), /valid email/);
	const created = await accounts.resolve(claims());
	assert.equal((await accounts.resolve({ ...claims(), email: undefined })).id, created.id);
});

test("disabled, deleted or locally demoted accounts are never reenabled or promoted", async () => {
	const created = await accounts.resolve(claims());
	for (const fields of [{ is_disabled: true }, { is_deleted: true }, { roles: [] }]) {
		await users.query().patchAndFetchById(created.id, { is_disabled: false, is_deleted: false, roles: ["admin"], ...fields });
		const before = await users.query().findById(created.id);
		await assert.rejects(accounts.resolve(claims()), /unavailable/);
		assert.deepEqual(await users.query().findById(created.id), before);
	}
});

test("parallel callbacks resolve one identity and one new account", async () => {
	const results = await Promise.all(Array.from({ length: 16 }, () => accounts.resolve(claims())));
	assert.equal(new Set(results.map(user => user.id)).size, 1);
	assert.equal((await db("user")).length, 2); assert.equal((await db("oidc_identity")).length, 1);
});

test("independent processes serialize the same first-login identity without retrying or duplicates", async () => {
	const worker = new URL("./oidc-worker.js", import.meta.url).pathname;
	const outputs = await Promise.all(Array.from({ length: 4 }, () => run(process.execPath, [worker], { timeout: 15000 })));
	const ids = outputs.map(output => JSON.parse(output.stdout.split("\n").find(line => line.startsWith("OIDC_RESULT=" )).slice(12)));
	assert.equal(new Set(ids).size, 1); assert.equal((await db("oidc_identity")).length, 1); assert.equal((await db("user")).length, 2);
});

test("failed permission insertion rolls back both the new user and immutable identity", async () => {
	const broken = new OidcAccounts({ database: db, users, issuer, group,
		permissions: { query() { return { insert() { throw new Error("controlled fixture failure"); } }; } } });
	await assert.rejects(broken.resolve(claims()), /controlled fixture/);
	assert.equal((await db("user")).length, 1); assert.equal((await db("oidc_identity")).length, 0);
});

test("explicit linking refuses duplicate subjects and duplicate local account associations", async () => {
	await accounts.linkExisting(claims("original-subject"), 1);
	await assert.rejects(accounts.linkExisting(claims("original-subject"), 1));
	await assert.rejects(accounts.linkExisting(claims("different-subject"), 1));
	assert.equal((await db("oidc_identity")).length, 1);
	assert.equal((await db("user")).length, 1);
});

test("provisioning requires an explicit secure issuer and application group", () => {
	for (const changed of [{issuer: "http://identity.example.test/"}, {issuer: "https://user:password@identity.example.test/"},
		{issuer: "https://identity.example.test/?query=value"}, {issuer: "invalid"}, {group: ""}, {group: []}]) {
		assert.throws(() => new OidcAccounts({database: db, users, permissions, issuer, group, ...changed}));
	}
});

test("a missing provisioning lock fails before any account is created", async () => {
	await db("oidc_provisioning_lock").delete();
	try {
		await assert.rejects(accounts.resolve(claims()), /lock missing/);
		assert.equal((await db("user")).length, 1); assert.equal((await db("oidc_identity")).length, 0);
	} finally { await db("oidc_provisioning_lock").insert({id: 1}); }
});
