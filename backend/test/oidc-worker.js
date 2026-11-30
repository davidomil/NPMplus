import database from "/app/db.js";
import users from "/app/models/user.js";
import permissions from "/app/models/user_permission.js";
import { OidcAccounts } from "../internal/oidc-accounts.js";
const db = database();
try {
	const accounts = new OidcAccounts({ database: db, users, permissions,
		issuer: "https://auth.example.test/application/o/npmplus/", group: "npmplus-admins" });
	const user = await accounts.resolve({ iss: "https://auth.example.test/application/o/npmplus/", sub: "new-subject",
		groups: ["npmplus-admins"], email: "new@example.test" });
	console.log("OIDC_RESULT=" + JSON.stringify(user.id));
} finally { await db.destroy(); }
