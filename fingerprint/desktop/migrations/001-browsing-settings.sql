-- Manual, one-time migration in a dedicated UTF-8 database. Fail on schema collisions.
BEGIN;
CREATE SCHEMA browsing;
REVOKE ALL ON SCHEMA browsing FROM PUBLIC;
CREATE TABLE browsing.labels (
    owner_id text COLLATE "C" NOT NULL CHECK (owner_id ~ '^[A-Za-z0-9_-]{1,128}$'),
    id uuid NOT NULL,
    version integer NOT NULL DEFAULT 1 CHECK (version > 0),
    settings jsonb NOT NULL,
    PRIMARY KEY (owner_id, id),
    CHECK (jsonb_typeof(settings) = 'object'
        AND settings ?& ARRAY['name', 'mode']
        AND settings - ARRAY['name', 'mode', 'group'] = '{}'::jsonb
        AND jsonb_typeof(settings->'mode') = 'string'
        AND settings->>'mode' IN ('private', 'persistent')
        AND jsonb_typeof(settings->'name') = 'string'
        AND settings->>'name' ~ '^[[:alnum:] _()（）-]{1,48}$'
        AND btrim(settings->>'name') <> ''
        AND (NOT (settings ? 'group') OR (
            jsonb_typeof(settings->'group') = 'string'
            AND settings->>'group' ~ '^[[:alnum:] _()（）-]{1,48}$'
            AND btrim(settings->>'group') <> ''
        )))
);
REVOKE ALL ON TABLE browsing.labels FROM PUBLIC;
COMMIT;
