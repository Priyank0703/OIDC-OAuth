ALTER TABLE "users" DROP CONSTRAINT "users_short_code_client_id_applications_client_id_fk";
--> statement-breakpoint
ALTER TABLE "users" DROP COLUMN "short_code_client_id";