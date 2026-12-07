-- The v1 blob a licence carried before `reissue` re-signed it as v2; source of the v1 allowlist.
ALTER TABLE licenses ADD COLUMN legacy_blob TEXT;
