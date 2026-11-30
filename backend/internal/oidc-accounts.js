export class OidcAccountError extends Error {}

const requireValue = (value, message) => {
	if (!value) throw new OidcAccountError(message);
};

export class OidcAccounts {
	constructor({ database, users, permissions, issuer, group }) {
		const url = new URL(issuer);
		requireValue(url.protocol === "https:" && url.hostname && !url.username && !url.password && !url.search && !url.hash
			&& issuer.length <= 512 && typeof group === "string" && group.length > 0, "OIDC provisioning configuration required");
		Object.assign(this, { database, users, permissions, issuer, group });
	}

	identity(claims) {
		requireValue(claims?.iss === this.issuer && typeof claims.sub === "string" && claims.sub.length > 0
			&& claims.sub.length <= 255 && !/[\x00-\x20\x7f]/.test(claims.sub), "Invalid immutable OIDC identity");
		requireValue(Array.isArray(claims.groups) && claims.groups.every(group => typeof group === "string")
			&& claims.groups.includes(this.group), "Required OIDC application group missing");
		return { issuer: this.issuer, subject: claims.sub };
	}

	async locked(operation) {
		return this.database.transaction(async transaction => {
			const changed = await transaction("oidc_provisioning_lock").where({ id: 1 }).update({ id: 1 });
			requireValue(changed === 1, "OIDC provisioning lock missing");
			return operation(transaction);
		});
	}

	async enabledAdministrator(transaction, userId) {
		const user = await this.users.query(transaction).findById(userId);
		requireValue(user && !user.is_deleted && !user.is_disabled && user.roles.includes("admin"), "Linked local administrator is unavailable");
		return user;
	}

	async linkExisting(claims, userId) {
		const identity = this.identity(claims);
		requireValue(Number.isSafeInteger(userId) && userId > 0, "Explicit existing local user required");
		return this.locked(async transaction => {
			await this.enabledAdministrator(transaction, userId);
			await transaction("oidc_identity").insert({ ...identity, user_id: userId });
			return userId;
		});
	}

	async resolve(claims) {
		const identity = this.identity(claims);
		return this.locked(async transaction => {
			const linked = await transaction("oidc_identity").where(identity).first();
			if (linked) return this.enabledAdministrator(transaction, linked.user_id);

			requireValue(typeof claims.email === "string" && claims.email.length <= 254
				&& /^[^@\s]+@[^@\s]+$/.test(claims.email), "A valid email is required for a new OIDC account");
			const email = claims.email.toLowerCase();
			const collision = await transaction("user").whereRaw("lower(email) = ?", [email]).first();
			requireValue(!collision, "Email belongs to an unlinked local account; explicit identity linking required");
			const user = await this.users.query(transaction).insertAndFetch({
				email, name: email, nickname: email, avatar: "/images/default-avatar.jpg", roles: ["admin"],
				is_deleted: false, is_disabled: false,
			});
			await this.permissions.query(transaction).insert({
				user_id: user.id, visibility: "all", proxy_hosts: "manage", redirection_hosts: "manage",
				dead_hosts: "manage", streams: "manage", access_lists: "manage", certificates: "manage",
			});
			await transaction("oidc_identity").insert({ ...identity, user_id: user.id });
			return user;
		});
	}
}
