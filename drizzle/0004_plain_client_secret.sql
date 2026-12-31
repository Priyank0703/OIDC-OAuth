ALTER TABLE "applications" RENAME COLUMN "secret_hash" TO "client_secret";
--> statement-breakpoint
ALTER TABLE "applications" RENAME CONSTRAINT "applications_secret_hash_unique" TO "applications_client_secret_unique";
--> statement-breakpoint
-- Rotate existing credentials because the original secrets cannot be recovered.
UPDATE "applications" SET "client_secret" = translate(
  rtrim(encode(uuid_send(gen_random_uuid()) || uuid_send(gen_random_uuid()), 'base64'), '='),
  '+/', '-_'
);
