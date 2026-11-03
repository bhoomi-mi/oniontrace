SET search_path = oniontrace;

CREATE OR REPLACE VIEW candidate_score AS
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

CREATE OR REPLACE VIEW eval_per_service AS
SELECT gt.service_id, gt.leak_type, gt.host_id AS true_host,
       cs.rank AS true_host_rank
FROM ground_truth gt
LEFT JOIN candidate_score cs
       ON cs.service_id = gt.service_id AND cs.host_id = gt.host_id
WHERE gt.host_id IS NOT NULL;

CREATE OR REPLACE VIEW eval_summary AS
SELECT COUNT(*)                                              AS leaky_services,
       ROUND(AVG((true_host_rank = 1)::int)::numeric, 3)     AS precision_at_1,
       ROUND(AVG((true_host_rank <= 3)::int)::numeric, 3)    AS precision_at_3,
       ROUND(AVG(1.0 / true_host_rank)::numeric, 3)          AS mrr
FROM eval_per_service;
