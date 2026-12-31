CREATE TABLE IF NOT EXISTS "applications" (
	"client_id" text PRIMARY KEY NOT NULL,
	"secret_hash" text NOT NULL,
	"display_name" text NOT NULL,
	"application_url" text NOT NULL,
	"redirect_uri" text NOT NULL,
	CONSTRAINT "applications_secret_hash_unique" UNIQUE("secret_hash")
);
