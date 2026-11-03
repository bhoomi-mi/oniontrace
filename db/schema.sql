DROP SCHEMA IF EXISTS oniontrace CASCADE;
CREATE SCHEMA oniontrace;
SET search_path = oniontrace;

CREATE TABLE fingerprint_type (
type_id  SMALLINT PRIMARY KEY,
name     TEXT UNIQUE NOT NULL,
description TEXT
);
INSERT INTO fingerprint_typ VALUES
([200~1,'tls_cert_sha256','SHA-256 of the TLS certificate'),
 (2,'ssh_hostkey_sha256','SHA-256 of the SSH host key'),
 (3,'favicon_mmh3','MurmurHash3 of base64 favicon (Shodan style)'),
 (4,'html_struct_hash','Hash of the HTML tag sequence'),
 (5,'server_banner','Server header / banner string'),
 (6,'etag_pattern','ETag format pattern'),
 (7,'tracker_id','Analytics / tracker identifier'),
 (8,'email','Contact email address'),
 (9,'pgp_key_id','PGP key ID'),
 (10,'username','Handle / username'),
 (11,'btc_address','Bitcoin address');
CREATE TABLE onion_service (
    service_id    SERIAL PRIMARY KEY,
    onion_address TEXT UNIQUE NOT NULL CHECK (onion_address LIKE '%.onion'),
    source        TEXT NOT NULL,
    is_lab        BOOLEAN NOT NULL DEFAULT FALSE,
    first_seen    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE crawl_request (
    request_id   BIGSERIAL PRIMARY KEY,
    service_id   INT NOT NULL REFERENCES onion_service ON DELETE CASCADE,
    url          TEXT NOT NULL,
    requested_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    status_code  INT,
    headers      JSONB,
    body_sha256  CHAR(64)
[200~);
CREATE INDEX ON crawl_request (service_id);

CREATE TABLE fingerprint (
    fp_id   BIGSERIAL PRIMARY KEY,
    type_id SMALLINT NOT NULL REFERENCES fingerprint_type,
    value   TEXT NOT NULL,
    UNIQUE (type_id, value)
);

CREATE TABLE service_fingerprint (
    service_id  INT    NOT NULL REFERENCES onion_service ON DELETE CASCADE,
    fp_id       BIGINT NOT NULL REFERENCES fingerprint,
    request_id  BIGINT REFERENCES crawl_request,
    observed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (service_id, fp_id)
);
REATE INDEX ON service_fingerprint (fp_id);

CREATE TABLE clearnet_host (
    host_id    SERIAL PRIMARY KEY,
    ip         INET UNIQUE NOT NULL,
    hostname   TEXT,
    source     TEXT NOT NULL,
    is_decoy   BOOLEAN NOT NULL DEFAULT FALSE,
    first_seen TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE host_fingerprint (
    host_id     INT    NOT NULL REFERENCES clearnet_host ON DELETE CASCADE,
    fp_id       BIGINT NOT NULL REFERENCES fingerprint,
    port        INT,
    observed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (host_id, fp_id)
);
CREATE INDEX ON host_fingerprint (fp_id);

CREATE TABLE btc_tx_input (
    txid    TEXT   NOT NULL,
    fp_id   BIGINT NOT NULL REFERENCES fingerprint,
    PRIMARY KEY (txid, fp_id)
);
CREATE TABLE wallet_cluster_member (
    cluster_id INT    NOT NULL,
    fp_id      BIGINT NOT NULL REFERENCES fingerprint,
    PRIMARY KEY (cluster_id, fp_id)
);

CREATE TABLE analysis_run (
    run_id     SERIAL PRIMARY KEY,
    started_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    params     JSONB
);
CREATE TABLE match_result (
    run_id     INT   NOT NULL REFERENCES analysis_run ON DELETE CASCADE,
    service_id INT   NOT NULL REFERENCES onion_service,
    host_id    INT   NOT NULL REFERENCES clearnet_host,
    score      REAL  NOT NULL,
    rank       INT   NOT NULL,
    PRIMARY KEY (run_id, service_id, host_id)
);
CREATE TABLE match_evidence (
    run_id     INT    NOT NULL,
    service_id INT    NOT NULL,
    host_id    INT    NOT NULL,
    fp_id      BIGINT NOT NULL REFERENCES fingerprint,
    weight     REAL   NOT NULL,
    FOREIGN KEY (run_id, service_id, host_id) REFERENCES match_result ON DELETE CASCADE
);
CREATE TABLE ground_truth (
    service_id INT PRIMARY KEY REFERENCES onion_service,
    host_id    INT REFERENCES clearnet_host,
    leak_type  TEXT NOT NULL
);

CREATE VIEW fp_weight AS
SELECT f.fp_id,
       COUNT(DISTINCT hf.host_id) AS df,
       GREATEST(LN( (SELECT COUNT(*) FROM clearnet_host)::float
                    / NULLIF(COUNT(DISTINCT hf.host_id),0) ), 0) AS weight
FROM fingerprint f
JOIN host_fingerprint hf USING (fp_id)
GROUP BY f.fp_id;

CREATE VIEW candidate_score AS
SELECT sf.service_id,
       hf.host_id,
       SUM(w.weight)                                   AS raw_score,
       COUNT(*)                                        AS shared_fps,
       RANK() OVER (PARTITION BY sf.service_id ORDER BY SUM(w.weight) DESC) AS rank
FROM service_fingerprint sf
JOIN host_fingerprint hf USING (fp_id)
JOIN fp_weight w         USING (fp_id)
GROUP BY sf.service_id, hf.host_id
HAVING SUM(w.weight) > 0;

CREATE VIEW eval_per_service AS
SELECT gt.service_id, gt.leak_type, gt.host_id AS true_host,
       cs.rank AS true_host_rank
FROM ground_truth gt
LEFT JOIN candidate_score cs
       ON cs.service_id = gt.service_id AND cs.host_id = gt.host_id
WHERE gt.host_id IS NOT NULL;

CREATE VIEW eval_summary AS
SELECT COUNT(*)                                              AS leaky_services,
       ROUND(AVG((true_host_rank = 1)::int)::numeric, 3)     AS precision_at_1,
       ROUND(AVG((true_host_rank <= 3)::int)::numeric, 3)    AS precision_at_3,
       ROUND(AVG(1.0 / true_host_rank)::numeric, 3)          AS mrr
FROM eval_per_service;
