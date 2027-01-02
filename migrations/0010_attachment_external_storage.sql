-- Image payloads (PNG/JPEG/GIF/WebP) and AES-256-GCM ciphertexts are high-entropy
-- and incompressible. Disabling TOAST compression avoids futile CPU work on every
-- attachment upload while keeping lossless external TOAST storage intact.

ALTER TABLE attachments ALTER COLUMN data SET STORAGE EXTERNAL;
