-- OnionTrace v2: real public hosts have a hostname, not a known IP.
SET search_path = oniontrace;
ALTER TABLE clearnet_host ALTER COLUMN ip DROP NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS clearnet_host_hostname_key ON clearnet_host (hostname) WHERE hostname IS NOT NULL;
