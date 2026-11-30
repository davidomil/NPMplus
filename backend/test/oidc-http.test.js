import assert from "node:assert/strict";
import { before, after, test } from "node:test";
import { generateKeyPairSync, createHash, randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { createServer } from "node:https";
import express from "/app/node_modules/express/index.js";
import cookieParser from "/app/node_modules/cookie-parser/index.js";
import jwt from "/app/node_modules/jsonwebtoken/index.js";
import database from "/app/db.js";
import users from "/app/models/user.js";
import permissions from "/app/models/user_permission.js";
import { getPublicKey } from "/app/lib/config.js";
import { up as initialSchema } from "/app/migrations/20180618015850_initial.js";
import { up as identitySchema } from "/app/migrations/20261130000001_oidc_identities.js";
import { OidcAccounts } from "/app/internal/oidc-accounts.js";
import router from "/app/routes/oidc.js";

const db = database(), group = "proxy-administrators", secret = "synthetic-cookie-signing-key";
const tls = { key: readFileSync("/data/tls.key"), cert: readFileSync("/data/tls.pem") };
const signing = generateKeyPairSync("rsa", { modulusLength: 2048 });
const jwk = { ...signing.publicKey.export({format: "jwk"}), kid: "fixture", use: "sig", alg: "RS256" };
let issuer, origin, provider, application, nextClaims, nextUserInfo;
const codes = new Map();

const listen = server => new Promise(resolve => server.listen(0, "127.0.0.1", () => resolve(server)));
const json = (response, value) => { response.setHeader("content-type", "application/json"); response.end(JSON.stringify(value)); };

before(async () => {
  await initialSchema(db); await identitySchema(db);
  await users.query().insert({ id: 1, email: "original@example.test", name: "Original", nickname: "Original",
    avatar: "/original.png", roles: ["admin"], is_deleted: false, is_disabled: false });
  provider = await listen(createServer(tls, async (request, response) => {
    const url = new URL(request.url, issuer);
    if (url.pathname === "/.well-known/openid-configuration") return json(response, {
      issuer, authorization_endpoint: issuer + "/authorize", token_endpoint: issuer + "/token", jwks_uri: issuer + "/jwks",
      userinfo_endpoint: issuer + "/userinfo", response_types_supported: ["code"], subject_types_supported: ["public"],
      id_token_signing_alg_values_supported: ["RS256"], token_endpoint_auth_methods_supported: ["client_secret_post"],
    });
    if (url.pathname === "/jwks") return json(response, { keys: [jwk] });
    if (url.pathname === "/userinfo") return json(response, nextUserInfo);
    if (url.pathname === "/token") {
      let body = ""; for await (const chunk of request) body += chunk;
      const parameters = new URLSearchParams(body), authorization = codes.get(parameters.get("code"));
      assert(authorization); codes.delete(parameters.get("code"));
      assert.equal(createHash("sha256").update(parameters.get("code_verifier")).digest("base64url"), authorization.challenge);
      assert.equal(parameters.get("client_secret"), "synthetic-client-secret");
      return json(response, { access_token: "synthetic-access-token", token_type: "Bearer", expires_in: 300,
        id_token: jwt.sign({ iss: issuer, aud: "fixture-client", nonce: authorization.nonce, ...authorization.claims },
          authorization.invalidSignature ? generateKeyPairSync("rsa", {modulusLength: 2048}).privateKey : signing.privateKey,
          { algorithm: "RS256", keyid: "fixture", expiresIn: 300 }) });
    }
    response.writeHead(404).end();
  }));
  issuer = `https://127.0.0.1:${provider.address().port}`;
  const app = express(); app.use(cookieParser(secret)); app.use("/api/oidc", router);
  application = await listen(createServer(tls, app));
  origin = `https://127.0.0.1:${application.address().port}`;
  Object.assign(process.env, { OIDC_ISSUER_URL: issuer, OIDC_CLIENT_ID: "fixture-client", OIDC_CLIENT_SECRET: "synthetic-client-secret",
    OIDC_REDIRECT_DOMAIN: new URL(origin).host, OIDC_AUTO_PROVISION_GROUP: group, OIDC_REQUIRE_VERIFIED_EMAIL: "false" });
});
after(async () => { await Promise.all([provider, application].map(server => new Promise(resolve => server.close(resolve)))); await db.destroy(); });

async function login(claims, userinfo, options = {}) {
  nextClaims = claims; nextUserInfo = userinfo;
  const start = await fetch(origin + "/api/oidc/", {redirect: "manual"});
  assert.equal(start.status, 302);
  const authorization = new URL(start.headers.get("location"));
  assert.equal(authorization.searchParams.get("scope"), "openid email groups");
  const cookie = start.headers.getSetCookie().map(value => value.split(";")[0]).join("; ");
  const code = randomUUID();
  codes.set(code, { claims: nextClaims, nonce: authorization.searchParams.get("nonce"), challenge: authorization.searchParams.get("code_challenge"),
    invalidSignature: options.invalidSignature });
  const response = await fetch(origin + "/api/oidc/callback?" + new URLSearchParams({ code, state: options.state || authorization.searchParams.get("state") }),
    { redirect: "manual", headers: { Cookie: cookie } });
  assert.equal(response.status, 302); assert.equal(response.headers.get("location"), "/");
  const issued = response.headers.getSetCookie().find(value => value.startsWith("__Host-Http-token="));
  if (!issued) return null;
  assert.match(issued, /; HttpOnly/); assert.match(issued, /; Secure/); assert.match(issued, /; SameSite=Strict/);
  const value = decodeURIComponent(issued.split(";")[0].split("=").slice(1).join("="));
  const token = value.slice(2, value.lastIndexOf("."));
  return jwt.verify(token, getPublicKey(), { algorithms: ["RS256"] }).attrs.id;
}

test("native HTTPS callback creates one administrator and keeps the immutable existing account link", async () => {
  const accounts = new OidcAccounts({database: db, users, permissions, issuer, group});
  await accounts.linkExisting({iss: issuer, sub: "original-subject", groups: [group]}, 1);
  const before = await users.query().findById(1);
  assert.equal(await login({sub: "original-subject", groups: [group], email: "changed@example.test"}), 1);
  assert.deepEqual(await users.query().findById(1), before);
  const created = await login({sub: "new-subject", groups: [group], email: "new@example.test"});
  assert(created > 1);
  assert.equal(await login({sub: "new-subject", groups: [group], email: "another@example.test"}), created);
  assert.equal((await db("user")).length, 2); assert.equal((await db("oidc_identity")).length, 2);
});

test("native signature/state validation and signed group claim deny account creation or email adoption", async () => {
  const before = await db("user"), links = await db("oidc_identity");
  assert.equal(await login({sub: "no-group", groups: [], email: "denied@example.test"}), null);
  assert.equal(await login({sub: "collision", groups: [group], email: "original@example.test"}), null);
  assert.equal(await login({sub: "userinfo-forgery", groups: []}, {sub: "userinfo-forgery", email: "forged@example.test", groups: [group], iss: issuer}), null);
  assert.equal(await login({sub: "wrong-issuer", groups: [group], email: "wrong@example.test", iss: "https://wrong.example.test/"}), null);
  assert.equal(await login({sub: "wrong-nonce", groups: [group], email: "nonce@example.test", nonce: "wrong"}), null);
  assert.equal(await login({sub: "wrong-state", groups: [group], email: "state@example.test"}, undefined, {state: "wrong"}), null);
  assert.equal(await login({sub: "wrong-signature", groups: [group], email: "signature@example.test"}, undefined, {invalidSignature: true}), null);
  assert.deepEqual(await db("user"), before); assert.deepEqual(await db("oidc_identity"), links);
});
