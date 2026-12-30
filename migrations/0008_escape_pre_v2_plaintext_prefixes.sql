-- Escape pre-v2 plaintext message bodies that collide with `enc:v2:` and reserve
-- the broader `enc:*` and `raw:*` prefix namespaces so future storage format
-- versions cannot collide with unencrypted user text.
-- Safe because zero genuine `enc:v2:` ciphertexts exist before this migration runs.
UPDATE messages
   SET body = 'raw:v1:' || body
 WHERE (starts_with(body, 'enc:') AND NOT starts_with(body, 'enc:v1:'))
    OR (starts_with(body, 'raw:') AND NOT starts_with(body, 'raw:v1:'));
