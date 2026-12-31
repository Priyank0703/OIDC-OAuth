-- Previously issued hashes cannot be converted back to the original codes.
UPDATE "users" SET "short_code_hash" = NULL, "short_code_client_id" = NULL, "short_code_expires_at" = NULL WHERE "short_code_hash" IS NOT NULL;
--> statement-breakpoint
ALTER TABLE "users" RENAME COLUMN "short_code_hash" TO "short_code";
--> statement-breakpoint
ALTER TABLE "users" RENAME CONSTRAINT "users_short_code_hash_unique" TO "users_short_code_unique";
