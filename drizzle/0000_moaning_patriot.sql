CREATE TABLE "connection" (
	"user_id" text NOT NULL,
	"provider" text NOT NULL,
	"external_id" text NOT NULL,
	"email" text,
	"scopes" text[] NOT NULL,
	"refresh_token_enc" text,
	"mode" text NOT NULL,
	"connected_at" timestamp with time zone NOT NULL,
	"last_sync_at" timestamp with time zone,
	CONSTRAINT "connection_user_id_provider_pk" PRIMARY KEY("user_id","provider")
);
--> statement-breakpoint
CREATE TABLE "event" (
	"event_id" text PRIMARY KEY NOT NULL,
	"owner_user_id" text NOT NULL,
	"connector" text NOT NULL,
	"source_tool" text NOT NULL,
	"source_id" text NOT NULL,
	"timestamp" timestamp with time zone NOT NULL,
	"ingested_at" timestamp with time zone NOT NULL,
	"payload" jsonb NOT NULL
);
--> statement-breakpoint
CREATE TABLE "oauth_state" (
	"state" text PRIMARY KEY NOT NULL,
	"user_id" text NOT NULL,
	"provider" text NOT NULL,
	"code_verifier" text NOT NULL,
	"browser_nonce_hash" text NOT NULL,
	"expires_at" timestamp with time zone NOT NULL
);
--> statement-breakpoint
CREATE INDEX "event_owner_timestamp_idx" ON "event" USING btree ("owner_user_id","timestamp");--> statement-breakpoint
CREATE INDEX "event_owner_connector_idx" ON "event" USING btree ("owner_user_id","connector");--> statement-breakpoint
CREATE INDEX "oauth_state_expires_at_idx" ON "oauth_state" USING btree ("expires_at");