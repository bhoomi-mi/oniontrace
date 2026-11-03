SET search_path = oniontrace;

INSERT INTO onion_service (onion_address, source, is_lab) VALUES
 ('labservice1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion','lab',TRUE),
 ('labservice2bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.onion','lab',TRUE),
 ('labservice3cccccccccccccccccccccccccccccccccccccccccccccccccc.onion','lab',TRUE);

INSERT INTO clearnet_host (ip, source, is_decoy) VALUES
 ('203.0.113.10','lab-sim',FALSE),('203.0.113.20','lab-sim',FALSE),
 ('198.51.100.1','lab-sim',TRUE),('198.51.100.2','lab-sim',TRUE),
 ('198.51.100.3','lab-sim',TRUE),('198.51.100.4','lab-sim',TRUE);

INSERT INTO fingerprint (type_id, value) VALUES
 (1,'certA'),(2,'sshkeyB'),(8,'op@example.test'),(5,'nginx/1.18'),(1,'certZ');

INSERT INTO service_fingerprint (service_id, fp_id) VALUES
 (1,1),(1,4),
 (2,2),(2,3),(2,4),
 (3,4),(3,5);

INSERT INTO host_fingerprint (host_id, fp_id) VALUES
 (1,1),(1,4),
 (2,2),(2,3),(2,4),
 (3,4),(4,4),(5,4),(6,4);

INSERT INTO ground_truth VALUES (1,1,'tls_cert'),(2,2,'ssh_key'),(3,NULL,'none');

\echo '--- candidate scores ---'
SELECT service_id, host_id, ROUND(raw_score::numeric,2) AS score, rank
FROM candidate_score ORDER BY service_id, rank LIMIT 20;

\echo '--- evaluation summary ---'
SELECT * FROM eval_summary;
