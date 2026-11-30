export async function up(knex) {
	await knex.schema.createTable("oidc_identity", table => {
		table.increments().primary();
		table.string("issuer", 512).notNullable();
		table.string("subject", 255).notNullable();
		table.integer("user_id").notNullable().unsigned().references("id").inTable("user").onDelete("RESTRICT");
		table.unique(["issuer", "subject"]);
		table.unique("user_id");
	});
	await knex.schema.createTable("oidc_provisioning_lock", table => table.integer("id").primary());
	await knex("oidc_provisioning_lock").insert({ id: 1 });
}

export async function down() {
	throw new Error("Preserve identity associations; restore an explicitly reviewed pre-migration snapshot to roll back");
}
