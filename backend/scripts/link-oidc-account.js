import { createHash } from "node:crypto";
import { lstat, readFile, open } from "node:fs/promises";
import { dirname } from "node:path";
import database from "../db.js";
import users from "../models/user.js";
import permissions from "../models/user_permission.js";
import { OidcAccounts } from "../internal/oidc-accounts.js";

const hash = value => createHash("sha256").update(JSON.stringify(value)).digest("hex");
const requireValue = (value, message) => { if (!value) throw new Error(message); };
async function privateInput(path) {
  const file = await lstat(path), parent = await lstat(dirname(path));
  requireValue(file.isFile() && file.nlink === 1 && (file.mode & 0o777) === 0o600 && file.size <= 8192
    && parent.isDirectory() && (parent.mode & 0o777) === 0o700, "private-input-required");
  return JSON.parse(await readFile(path, "utf8"));
}
async function privateOutput(path, value) {
  const parent = await lstat(dirname(path));
  requireValue(parent.isDirectory() && (parent.mode & 0o777) === 0o700, "private-output-parent-required");
  const file = await open(path, "wx", 0o600);
  try { await file.writeFile(JSON.stringify(value, null, 2) + "\n"); await file.sync(); }
  finally { await file.close(); }
}
async function facts(db, id) {
  return { user: await db("user").where({id}).first(),
    auth: await db("auth").where({user_id: id}).orderBy("id"),
    permissions: await db("user_permission").where({user_id: id}).orderBy("id") };
}

process.umask(0o077);
const db = database();
try {
	const [mode, input, output] = process.argv.slice(2);
	requireValue(["plan", "apply"].includes(mode) && input && output, "explicit-link-command-required");
	try { await lstat(output); throw new Error("new-private-output-required"); }
	catch (error) { if (error.code !== "ENOENT") throw error; }
  const requested = await privateInput(input);
  requireValue(requested.version === 1 && Number.isSafeInteger(requested.user_id) && requested.user_id > 0, "explicit-local-account-required");
  const accounts = new OidcAccounts({database: db, users, permissions, issuer: requested.issuer, group: requested.group});
  const claims = {iss: requested.issuer, sub: requested.subject, groups: [requested.group]};
  accounts.identity(claims);
  const before = await facts(db, requested.user_id);
  requireValue(before.user && !before.user.is_deleted && !before.user.is_disabled
    && JSON.parse(before.user.roles).includes("admin"), "enabled-existing-administrator-required");
  requireValue((await db("oidc_identity")).length === 0, "empty-initial-identity-table-required");
  const fingerprint = hash(before);
  if (mode === "plan") {
    requireValue(!requested.expected_native_sha256, "new-link-request-required");
    await privateOutput(output, {...requested, expected_native_sha256: fingerprint});
  } else {
    requireValue(requested.expected_native_sha256 === fingerprint, "existing-native-account-changed");
    await privateOutput(output + ".attempted.json", {version: 1, phase: "link-attempted", plan_sha256: hash(requested)});
    await accounts.linkExisting(claims, requested.user_id);
    requireValue(hash(await facts(db, requested.user_id)) === fingerprint, "existing-account-fields-changed");
    const links = await db("oidc_identity");
    requireValue(links.length === 1 && links[0].issuer === requested.issuer && links[0].subject === requested.subject
      && links[0].user_id === requested.user_id, "exact-immutable-link-required");
    await privateOutput(output, {version: 1, phase: "linked", user_id: requested.user_id,
      native_account_unchanged: true, plan_sha256: hash(requested)});
  }
  console.log(JSON.stringify({ok: true, phase: mode, private_output_written: true}));
} catch (error) {
  console.error(JSON.stringify({ok: false, error: /^[a-z-]+$/.test(error.message) ? error.message : error.name,
    automatic_retry: false})); process.exitCode = 1;
} finally { await db.destroy(); }
