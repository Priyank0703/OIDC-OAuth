import {
  uuid,
  pgTable,
  varchar,
  text,
  boolean,
  timestamp,
} from "drizzle-orm/pg-core";

export const usersTable = pgTable("users", {
  id: uuid("id").primaryKey().defaultRandom(),

  firstName: varchar("first_name", { length: 25 }),
  lastName: varchar("last_name", { length: 25 }),

  profileImageURL: text("profile_image_url"),

  email: varchar("email", { length: 322 }).notNull(),
  emailVerified: boolean("email_verified").default(false).notNull(),

  password: varchar("password", { length: 66 }),
  salt: text("salt"),
  shortCode: text("short_code").unique(),
  shortCodeClientId: text("short_code_client_id").references(
    () => applicationsTable.clientId,
    { onDelete: "set null" },
  ),
  shortCodeExpiresAt: timestamp("short_code_expires_at", { withTimezone: true }),

  createdAt: timestamp("created_at").defaultNow().notNull(),
  updatedAt: timestamp("updated_at").$onUpdate(() => new Date()),
});

export const applicationsTable = pgTable("applications", {
  clientId: text("client_id").primaryKey(),
  clientSecret: text("client_secret").notNull().unique(),
  applicationName: text("display_name").notNull(),
  applicationDomain: text("application_url").notNull(),
  redirectUrl: text("redirect_uri").notNull(),
});
