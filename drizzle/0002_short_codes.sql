ALTER TABLE "users" ADD COLUMN "short_code_hash" text;--> statement-breakpoint
ALTER TABLE "users" ADD COLUMN "short_code_client_id" text;--> statement-breakpoint
ALTER TABLE "users" ADD COLUMN "short_code_expires_at" timestamp with time zone;--> statement-breakpoint
ALTER TABLE "users" ADD CONSTRAINT "users_short_code_client_id_applications_client_id_fk" FOREIGN KEY ("short_code_client_id") REFERENCES "public"."applications"("client_id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "users" ADD CONSTRAINT "users_short_code_hash_unique" UNIQUE("short_code_hash");