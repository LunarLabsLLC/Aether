ALTER TABLE oidc_providers ADD COLUMN allowed_domains text[] NOT NULL DEFAULT '{}';
