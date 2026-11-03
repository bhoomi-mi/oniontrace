--
-- PostgreSQL database dump
--

\restrict QDov77MVf1BgknbHitOi2cGMzMr8FW4dSmLRj08OuE5ZXIF9lzkbgEuy5h2dfU9

-- Dumped from database version 18.6 (Debian 18.6-3)
-- Dumped by pg_dump version 18.6 (Debian 18.6-3)

SET statement_timeout = 0;
SET lock_timeout = 0;
SET idle_in_transaction_session_timeout = 0;
SET transaction_timeout = 0;
SET client_encoding = 'UTF8';
SET standard_conforming_strings = on;
SELECT pg_catalog.set_config('search_path', '', false);
SET check_function_bodies = false;
SET xmloption = content;
SET client_min_messages = warning;
SET row_security = off;

--
-- Name: oniontrace; Type: SCHEMA; Schema: -; Owner: -
--

CREATE SCHEMA oniontrace;


SET default_tablespace = '';

SET default_table_access_method = heap;

--
-- Name: analysis_run; Type: TABLE; Schema: oniontrace; Owner: -
--

CREATE TABLE oniontrace.analysis_run (
    run_id integer NOT NULL,
    started_at timestamp with time zone DEFAULT now() NOT NULL,
    params jsonb
);


--
-- Name: analysis_run_run_id_seq; Type: SEQUENCE; Schema: oniontrace; Owner: -
--

CREATE SEQUENCE oniontrace.analysis_run_run_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: analysis_run_run_id_seq; Type: SEQUENCE OWNED BY; Schema: oniontrace; Owner: -
--

ALTER SEQUENCE oniontrace.analysis_run_run_id_seq OWNED BY oniontrace.analysis_run.run_id;


--
-- Name: btc_tx_input; Type: TABLE; Schema: oniontrace; Owner: -
--

CREATE TABLE oniontrace.btc_tx_input (
    txid text NOT NULL,
    fp_id bigint NOT NULL
);


--
-- Name: clearnet_host; Type: TABLE; Schema: oniontrace; Owner: -
--

CREATE TABLE oniontrace.clearnet_host (
    host_id integer NOT NULL,
    ip inet NOT NULL,
    hostname text,
    source text NOT NULL,
    is_decoy boolean DEFAULT false NOT NULL,
    first_seen timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: fingerprint; Type: TABLE; Schema: oniontrace; Owner: -
--

CREATE TABLE oniontrace.fingerprint (
    fp_id bigint NOT NULL,
    type_id smallint NOT NULL,
    value text NOT NULL
);


--
-- Name: host_fingerprint; Type: TABLE; Schema: oniontrace; Owner: -
--

CREATE TABLE oniontrace.host_fingerprint (
    host_id integer NOT NULL,
    fp_id bigint NOT NULL,
    port integer,
    observed_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: fp_weight; Type: VIEW; Schema: oniontrace; Owner: -
--

CREATE VIEW oniontrace.fp_weight AS
 SELECT f.fp_id,
    count(DISTINCT hf.host_id) AS df,
    GREATEST(ln(((( SELECT count(*) AS count
           FROM oniontrace.clearnet_host))::double precision / (NULLIF(count(DISTINCT hf.host_id), 0))::double precision)), (0)::double precision) AS weight
   FROM (oniontrace.fingerprint f
     JOIN oniontrace.host_fingerprint hf USING (fp_id))
  GROUP BY f.fp_id;


--
-- Name: service_fingerprint; Type: TABLE; Schema: oniontrace; Owner: -
--

CREATE TABLE oniontrace.service_fingerprint (
    service_id integer NOT NULL,
    fp_id bigint NOT NULL,
    request_id bigint,
    observed_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: candidate_score; Type: VIEW; Schema: oniontrace; Owner: -
--

CREATE VIEW oniontrace.candidate_score AS
 SELECT sf.service_id,
    hf.host_id,
    sum(w.weight) AS raw_score,
    count(*) AS shared_fps,
    rank() OVER (PARTITION BY sf.service_id ORDER BY (sum(w.weight)) DESC) AS rank
   FROM ((oniontrace.service_fingerprint sf
     JOIN oniontrace.host_fingerprint hf USING (fp_id))
     JOIN oniontrace.fp_weight w USING (fp_id))
  GROUP BY sf.service_id, hf.host_id
 HAVING (sum(w.weight) > (0)::double precision);


--
-- Name: clearnet_host_host_id_seq; Type: SEQUENCE; Schema: oniontrace; Owner: -
--

CREATE SEQUENCE oniontrace.clearnet_host_host_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: clearnet_host_host_id_seq; Type: SEQUENCE OWNED BY; Schema: oniontrace; Owner: -
--

ALTER SEQUENCE oniontrace.clearnet_host_host_id_seq OWNED BY oniontrace.clearnet_host.host_id;


--
-- Name: confident_match; Type: VIEW; Schema: oniontrace; Owner: -
--

CREATE VIEW oniontrace.confident_match AS
 SELECT service_id,
    host_id,
    raw_score,
    shared_fps,
    rank
   FROM oniontrace.candidate_score
  WHERE (raw_score >= (3)::double precision);


--
-- Name: crawl_request; Type: TABLE; Schema: oniontrace; Owner: -
--

CREATE TABLE oniontrace.crawl_request (
    request_id bigint NOT NULL,
    service_id integer NOT NULL,
    url text NOT NULL,
    requested_at timestamp with time zone DEFAULT now() NOT NULL,
    status_code integer,
    headers jsonb,
    body_sha256 character(64)
);


--
-- Name: crawl_request_request_id_seq; Type: SEQUENCE; Schema: oniontrace; Owner: -
--

CREATE SEQUENCE oniontrace.crawl_request_request_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: crawl_request_request_id_seq; Type: SEQUENCE OWNED BY; Schema: oniontrace; Owner: -
--

ALTER SEQUENCE oniontrace.crawl_request_request_id_seq OWNED BY oniontrace.crawl_request.request_id;


--
-- Name: ground_truth; Type: TABLE; Schema: oniontrace; Owner: -
--

CREATE TABLE oniontrace.ground_truth (
    service_id integer NOT NULL,
    host_id integer,
    leak_type text NOT NULL
);


--
-- Name: eval_per_service; Type: VIEW; Schema: oniontrace; Owner: -
--

CREATE VIEW oniontrace.eval_per_service AS
 SELECT gt.service_id,
    gt.leak_type,
    gt.host_id AS true_host,
    cs.rank AS true_host_rank
   FROM (oniontrace.ground_truth gt
     LEFT JOIN oniontrace.candidate_score cs ON (((cs.service_id = gt.service_id) AND (cs.host_id = gt.host_id))))
  WHERE (gt.host_id IS NOT NULL);


--
-- Name: eval_summary; Type: VIEW; Schema: oniontrace; Owner: -
--

CREATE VIEW oniontrace.eval_summary AS
 SELECT count(*) AS leaky_services,
    round(avg(((true_host_rank = 1))::integer), 3) AS precision_at_1,
    round(avg(((true_host_rank <= 3))::integer), 3) AS precision_at_3,
    round(avg((1.0 / (true_host_rank)::numeric)), 3) AS mrr
   FROM oniontrace.eval_per_service;


--
-- Name: fingerprint_fp_id_seq; Type: SEQUENCE; Schema: oniontrace; Owner: -
--

CREATE SEQUENCE oniontrace.fingerprint_fp_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: fingerprint_fp_id_seq; Type: SEQUENCE OWNED BY; Schema: oniontrace; Owner: -
--

ALTER SEQUENCE oniontrace.fingerprint_fp_id_seq OWNED BY oniontrace.fingerprint.fp_id;


--
-- Name: fingerprint_type; Type: TABLE; Schema: oniontrace; Owner: -
--

CREATE TABLE oniontrace.fingerprint_type (
    type_id smallint NOT NULL,
    name text NOT NULL,
    description text
);


--
-- Name: match_evidence; Type: TABLE; Schema: oniontrace; Owner: -
--

CREATE TABLE oniontrace.match_evidence (
    run_id integer NOT NULL,
    service_id integer NOT NULL,
    host_id integer NOT NULL,
    fp_id bigint NOT NULL,
    weight real NOT NULL
);


--
-- Name: match_result; Type: TABLE; Schema: oniontrace; Owner: -
--

CREATE TABLE oniontrace.match_result (
    run_id integer NOT NULL,
    service_id integer NOT NULL,
    host_id integer NOT NULL,
    score real NOT NULL,
    rank integer NOT NULL
);


--
-- Name: onion_service; Type: TABLE; Schema: oniontrace; Owner: -
--

CREATE TABLE oniontrace.onion_service (
    service_id integer NOT NULL,
    onion_address text NOT NULL,
    source text NOT NULL,
    is_lab boolean DEFAULT false NOT NULL,
    first_seen timestamp with time zone DEFAULT now() NOT NULL,
    last_seen timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT onion_service_onion_address_check CHECK ((onion_address ~~ '%.onion'::text))
);


--
-- Name: onion_service_service_id_seq; Type: SEQUENCE; Schema: oniontrace; Owner: -
--

CREATE SEQUENCE oniontrace.onion_service_service_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: onion_service_service_id_seq; Type: SEQUENCE OWNED BY; Schema: oniontrace; Owner: -
--

ALTER SEQUENCE oniontrace.onion_service_service_id_seq OWNED BY oniontrace.onion_service.service_id;


--
-- Name: wallet_cluster_member; Type: TABLE; Schema: oniontrace; Owner: -
--

CREATE TABLE oniontrace.wallet_cluster_member (
    cluster_id integer NOT NULL,
    fp_id bigint NOT NULL
);


--
-- Name: analysis_run run_id; Type: DEFAULT; Schema: oniontrace; Owner: -
--

ALTER TABLE ONLY oniontrace.analysis_run ALTER COLUMN run_id SET DEFAULT nextval('oniontrace.analysis_run_run_id_seq'::regclass);


--
-- Name: clearnet_host host_id; Type: DEFAULT; Schema: oniontrace; Owner: -
--

ALTER TABLE ONLY oniontrace.clearnet_host ALTER COLUMN host_id SET DEFAULT nextval('oniontrace.clearnet_host_host_id_seq'::regclass);


--
-- Name: crawl_request request_id; Type: DEFAULT; Schema: oniontrace; Owner: -
--

ALTER TABLE ONLY oniontrace.crawl_request ALTER COLUMN request_id SET DEFAULT nextval('oniontrace.crawl_request_request_id_seq'::regclass);


--
-- Name: fingerprint fp_id; Type: DEFAULT; Schema: oniontrace; Owner: -
--

ALTER TABLE ONLY oniontrace.fingerprint ALTER COLUMN fp_id SET DEFAULT nextval('oniontrace.fingerprint_fp_id_seq'::regclass);


--
-- Name: onion_service service_id; Type: DEFAULT; Schema: oniontrace; Owner: -
--

ALTER TABLE ONLY oniontrace.onion_service ALTER COLUMN service_id SET DEFAULT nextval('oniontrace.onion_service_service_id_seq'::regclass);


--
-- Data for Name: analysis_run; Type: TABLE DATA; Schema: oniontrace; Owner: -
--

COPY oniontrace.analysis_run (run_id, started_at, params) FROM stdin;
\.


--
-- Data for Name: btc_tx_input; Type: TABLE DATA; Schema: oniontrace; Owner: -
--

COPY oniontrace.btc_tx_input (txid, fp_id) FROM stdin;
\.


--
-- Data for Name: clearnet_host; Type: TABLE DATA; Schema: oniontrace; Owner: -
--

COPY oniontrace.clearnet_host (host_id, ip, hostname, source, is_decoy, first_seen) FROM stdin;
1	198.18.0.1	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
2	198.18.0.2	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
3	198.18.0.3	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
4	198.18.0.4	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
5	198.18.0.5	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
6	198.18.0.6	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
7	198.18.0.7	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
8	198.18.0.8	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
9	198.18.0.9	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
10	198.18.0.10	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
11	198.18.0.11	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
12	198.18.0.12	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
13	198.18.0.13	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
14	198.18.0.14	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
15	198.18.0.15	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
16	198.18.0.16	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
17	198.18.0.17	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
18	198.18.0.18	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
19	198.18.0.19	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
20	198.18.0.20	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
21	198.18.0.21	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
22	198.18.0.22	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
23	198.18.0.23	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
24	198.18.0.24	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
25	198.18.0.25	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
26	198.18.0.26	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
27	198.18.0.27	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
28	198.18.0.28	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
29	198.18.0.29	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
30	198.18.0.30	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
31	198.18.0.31	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
32	198.18.0.32	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
33	198.18.0.33	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
34	198.18.0.34	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
35	198.18.0.35	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
36	198.18.0.36	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
37	198.18.0.37	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
38	198.18.0.38	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
39	198.18.0.39	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
40	198.18.0.40	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
41	198.18.0.41	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
42	198.18.0.42	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
43	198.18.0.43	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
44	198.18.0.44	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
45	198.18.0.45	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
46	198.18.0.46	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
47	198.18.0.47	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
48	198.18.0.48	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
49	198.18.0.49	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
50	198.18.0.50	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
51	198.18.0.51	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
52	198.18.0.52	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
53	198.18.0.53	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
54	198.18.0.54	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
55	198.18.0.55	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
56	198.18.0.56	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
57	198.18.0.57	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
58	198.18.0.58	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
59	198.18.0.59	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
60	198.18.0.60	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
61	198.18.0.61	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
62	198.18.0.62	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
63	198.18.0.63	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
64	198.18.0.64	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
65	198.18.0.65	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
66	198.18.0.66	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
67	198.18.0.67	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
68	198.18.0.68	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
69	198.18.0.69	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
70	198.18.0.70	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
71	198.18.0.71	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
72	198.18.0.72	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
73	198.18.0.73	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
74	198.18.0.74	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
75	198.18.0.75	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
76	198.18.0.76	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
77	198.18.0.77	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
78	198.18.0.78	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
79	198.18.0.79	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
80	198.18.0.80	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
81	198.18.0.81	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
82	198.18.0.82	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
83	198.18.0.83	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
84	198.18.0.84	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
85	198.18.0.85	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
86	198.18.0.86	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
87	198.18.0.87	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
88	198.18.0.88	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
89	198.18.0.89	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
90	198.18.0.90	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
91	198.18.0.91	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
92	198.18.0.92	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
93	198.18.0.93	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
94	198.18.0.94	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
95	198.18.0.95	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
96	198.18.0.96	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
97	198.18.0.97	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
98	198.18.0.98	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
99	198.18.0.99	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
100	198.18.0.100	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
101	198.18.0.101	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
102	198.18.0.102	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
103	198.18.0.103	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
104	198.18.0.104	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
105	198.18.0.105	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
106	198.18.0.106	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
107	198.18.0.107	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
108	198.18.0.108	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
109	198.18.0.109	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
110	198.18.0.110	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
111	198.18.0.111	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
112	198.18.0.112	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
113	198.18.0.113	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
114	198.18.0.114	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
115	198.18.0.115	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
116	198.18.0.116	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
117	198.18.0.117	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
118	198.18.0.118	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
119	198.18.0.119	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
120	198.18.0.120	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
121	198.18.0.121	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
122	198.18.0.122	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
123	198.18.0.123	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
124	198.18.0.124	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
125	198.18.0.125	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
126	198.18.0.126	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
127	198.18.0.127	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
128	198.18.0.128	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
129	198.18.0.129	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
130	198.18.0.130	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
131	198.18.0.131	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
132	198.18.0.132	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
133	198.18.0.133	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
134	198.18.0.134	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
135	198.18.0.135	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
136	198.18.0.136	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
137	198.18.0.137	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
138	198.18.0.138	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
139	198.18.0.139	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
140	198.18.0.140	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
141	198.18.0.141	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
142	198.18.0.142	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
143	198.18.0.143	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
144	198.18.0.144	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
145	198.18.0.145	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
146	198.18.0.146	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
147	198.18.0.147	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
148	198.18.0.148	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
149	198.18.0.149	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
150	198.18.0.150	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
151	198.18.0.151	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
152	198.18.0.152	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
153	198.18.0.153	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
154	198.18.0.154	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
155	198.18.0.155	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
156	198.18.0.156	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
157	198.18.0.157	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
158	198.18.0.158	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
159	198.18.0.159	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
160	198.18.0.160	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
161	198.18.0.161	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
162	198.18.0.162	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
163	198.18.0.163	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
164	198.18.0.164	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
165	198.18.0.165	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
166	198.18.0.166	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
167	198.18.0.167	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
168	198.18.0.168	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
169	198.18.0.169	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
170	198.18.0.170	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
171	198.18.0.171	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
172	198.18.0.172	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
173	198.18.0.173	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
174	198.18.0.174	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
175	198.18.0.175	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
176	198.18.0.176	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
177	198.18.0.177	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
178	198.18.0.178	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
179	198.18.0.179	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
180	198.18.0.180	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
181	198.18.0.181	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
182	198.18.0.182	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
183	198.18.0.183	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
184	198.18.0.184	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
185	198.18.0.185	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
186	198.18.0.186	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
187	198.18.0.187	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
188	198.18.0.188	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
189	198.18.0.189	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
190	198.18.0.190	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
191	198.18.0.191	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
192	198.18.0.192	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
193	198.18.0.193	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
194	198.18.0.194	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
195	198.18.0.195	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
196	198.18.0.196	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
197	198.18.0.197	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
198	198.18.0.198	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
199	198.18.0.199	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
200	198.18.0.200	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
201	198.18.0.201	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
202	198.18.0.202	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
203	198.18.0.203	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
204	198.18.0.204	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
205	198.18.0.205	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
206	198.18.0.206	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
207	198.18.0.207	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
208	198.18.0.208	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
209	198.18.0.209	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
210	198.18.0.210	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
211	198.18.0.211	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
212	198.18.0.212	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
213	198.18.0.213	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
214	198.18.0.214	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
215	198.18.0.215	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
216	198.18.0.216	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
217	198.18.0.217	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
218	198.18.0.218	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
219	198.18.0.219	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
220	198.18.0.220	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
221	198.18.0.221	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
222	198.18.0.222	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
223	198.18.0.223	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
224	198.18.0.224	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
225	198.18.0.225	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
226	198.18.0.226	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
227	198.18.0.227	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
228	198.18.0.228	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
229	198.18.0.229	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
230	198.18.0.230	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
231	198.18.0.231	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
232	198.18.0.232	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
233	198.18.0.233	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
234	198.18.0.234	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
235	198.18.0.235	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
236	198.18.0.236	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
237	198.18.0.237	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
238	198.18.0.238	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
239	198.18.0.239	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
240	198.18.0.240	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
241	198.18.0.241	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
242	198.18.0.242	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
243	198.18.0.243	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
244	198.18.0.244	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
245	198.18.0.245	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
246	198.18.0.246	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
247	198.18.0.247	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
248	198.18.0.248	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
249	198.18.0.249	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
250	198.18.0.250	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
251	198.18.1.1	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
252	198.18.1.2	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
253	198.18.1.3	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
254	198.18.1.4	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
255	198.18.1.5	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
256	198.18.1.6	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
257	198.18.1.7	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
258	198.18.1.8	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
259	198.18.1.9	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
260	198.18.1.10	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
261	198.18.1.11	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
262	198.18.1.12	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
263	198.18.1.13	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
264	198.18.1.14	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
265	198.18.1.15	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
266	198.18.1.16	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
267	198.18.1.17	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
268	198.18.1.18	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
269	198.18.1.19	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
270	198.18.1.20	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
271	198.18.1.21	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
272	198.18.1.22	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
273	198.18.1.23	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
274	198.18.1.24	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
275	198.18.1.25	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
276	198.18.1.26	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
277	198.18.1.27	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
278	198.18.1.28	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
279	198.18.1.29	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
280	198.18.1.30	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
281	198.18.1.31	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
282	198.18.1.32	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
283	198.18.1.33	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
284	198.18.1.34	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
285	198.18.1.35	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
286	198.18.1.36	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
287	198.18.1.37	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
288	198.18.1.38	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
289	198.18.1.39	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
290	198.18.1.40	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
291	198.18.1.41	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
292	198.18.1.42	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
293	198.18.1.43	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
294	198.18.1.44	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
295	198.18.1.45	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
296	198.18.1.46	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
297	198.18.1.47	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
298	198.18.1.48	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
299	198.18.1.49	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
300	198.18.1.50	\N	lab-sim	t	2026-11-03 23:02:02.219518+05:30
301	203.0.113.10	\N	lab-sim	f	2026-11-03 23:02:02.219518+05:30
302	203.0.113.11	\N	lab-sim	f	2026-11-03 23:02:02.219518+05:30
303	203.0.113.12	\N	lab-sim	f	2026-11-03 23:02:02.219518+05:30
304	203.0.113.13	\N	lab-sim	f	2026-11-03 23:02:02.219518+05:30
\.


--
-- Data for Name: crawl_request; Type: TABLE DATA; Schema: oniontrace; Owner: -
--

COPY oniontrace.crawl_request (request_id, service_id, url, requested_at, status_code, headers, body_sha256) FROM stdin;
3	6	http://3g7gyhj5uuflo3za6j5on6vvawuldipfklqvnwgquurcamrd2obfcoqd.onion	2026-11-03 18:18:59.897705+05:30	200	{"Date": "Tue, 03 Nov 2026 12:48:56 GMT", "ETag": "W/\\"6ae9729a-a5\\"", "Server": "nginx/1.22.1", "Connection": "keep-alive", "Content-Type": "text/html", "Last-Modified": "Tue, 03 Nov 2026 05:35:22 GMT", "Content-Encoding": "gzip", "Transfer-Encoding": "chunked"}	07ff25183f45cf161f1534c94542335e26e80252f0f9d272b52260fdd98a8f23
4	6	http://3g7gyhj5uuflo3za6j5on6vvawuldipfklqvnwgquurcamrd2obfcoqd.onion	2026-11-03 23:01:14.526922+05:30	200	{"Date": "Tue, 03 Nov 2026 17:31:14 GMT", "ETag": "W/\\"6ae9729a-a5\\"", "Server": "nginx/1.22.1", "Connection": "keep-alive", "Content-Type": "text/html", "Last-Modified": "Tue, 03 Nov 2026 05:35:22 GMT", "Content-Encoding": "gzip", "Transfer-Encoding": "chunked"}	07ff25183f45cf161f1534c94542335e26e80252f0f9d272b52260fdd98a8f23
5	8	http://bgthjmlkeklskwlun5i5ivsf7ovv2aa2jtcxpimqatbse4gkgbm52uid.onion	2026-11-03 23:01:16.061489+05:30	200	{"Date": "Tue, 03 Nov 2026 17:31:15 GMT", "ETag": "W/\\"6aea1980-112\\"", "Server": "nginx/1.22.1", "Connection": "keep-alive", "Content-Type": "text/html", "Last-Modified": "Tue, 03 Nov 2026 17:27:28 GMT", "Content-Encoding": "gzip", "Transfer-Encoding": "chunked"}	09122f7e640211249215acd0624c51b0b0b469745c79fde69fe4edc09aadd33f
6	9	http://hdwnwcve275r5x4uw7wh2cpspya64oopd2hbqo2rtbnipkc35h5w5kad.onion	2026-11-03 23:01:17.355797+05:30	200	{"Date": "Tue, 03 Nov 2026 17:31:16 GMT", "ETag": "W/\\"6aea1980-102\\"", "Server": "nginx/1.22.1", "Connection": "keep-alive", "Content-Type": "text/html", "Last-Modified": "Tue, 03 Nov 2026 17:27:28 GMT", "Content-Encoding": "gzip", "Transfer-Encoding": "chunked"}	bf07905e7dc969a158a32704c99927bd09fd70f7342301e89f77d27f7559264a
7	10	http://yc3yvqe6ab72m5ce4szf4fxy7b3bdyeo5vbe6xrxabvyxrneoftxwfyd.onion	2026-11-03 23:01:18.712026+05:30	200	{"Date": "Tue, 03 Nov 2026 17:31:18 GMT", "ETag": "W/\\"6aea1980-e8\\"", "Server": "nginx/1.22.1", "Connection": "keep-alive", "Content-Type": "text/html", "Last-Modified": "Tue, 03 Nov 2026 17:27:28 GMT", "Content-Encoding": "gzip", "Transfer-Encoding": "chunked"}	fdd12022df40c50c7d418d3c01371e8415a7851c376830810c122255312808b0
8	11	http://77y6usrscyudgrkitmiv4uumof3cjj6hrtax5b54ugrroiadw3uaifqd.onion	2026-11-03 23:01:20.49328+05:30	200	{"Date": "Tue, 03 Nov 2026 17:31:20 GMT", "ETag": "W/\\"6aea1980-103\\"", "Server": "nginx/1.22.1", "Connection": "keep-alive", "Content-Type": "text/html", "Last-Modified": "Tue, 03 Nov 2026 17:27:28 GMT", "Content-Encoding": "gzip", "Transfer-Encoding": "chunked"}	9a2f957c5d278d08bf79dab745dc8a9690ca1b4a9e8751947b8934444b471a21
\.


--
-- Data for Name: fingerprint; Type: TABLE DATA; Schema: oniontrace; Owner: -
--

COPY oniontrace.fingerprint (fp_id, type_id, value) FROM stdin;
8	4	87dcd16df54d14ad809c7920cd2d8c00d421a5f6e9cb15784d3b8162277dfe7d
9	5	nginx/1.22.1
10	8	shop1@lab.example.test
12	4	13bec63f36ffec5e15623e3a2949c453abb7d42bbc6b6c79ac0564bd72a6a612
13	8	user234054@example.test
15	4	76e363e64e958360ecb8a3d6b7ef48797032a7d0a36a16c46d16f38db7143549
17	4	42ba95f056751352ca4cec7507d6e6fb6123ed66bbcf7e7f87b528ee428b2534
18	8	user243963@example.test
19	5	Microsoft-IIS/10.0
20	4	1c6f7c0651ab09e7383b88fd2cbf72f8e4d2ab9c667fd841358c0948142fab74
22	4	17f5b07979d4fd7086eb0604839cf130b40f6a31403a34b3c42ef63d84fd7cb2
23	8	user911528@example.test
25	4	7f7430e9f1c5fc8e9e30f6405742ab2261e25b4e1e852ff91ced52e42efca612
26	5	Apache/2.4.57
31	4	0258bf6d18c0e4c3a04cc138702b2e7067c9af8f65487ed374cfae0e95bd6f67
32	5	nginx/1.18.0
33	4	45c953f5424cf564f384d91570a6957ad3077068cb5fdddb72275e09ab31b961
37	4	abf41a940156aa7c22f9a60a8017973fa06a0766124e1b90e98928442f4e2711
38	8	user238969@example.test
40	4	62197afefab85318960aca7cb91db490d3004d9837ba2b5fdec8d036a6e59d7d
46	4	008528de94b68f2e6dcc16f9d5bf72f1f97c19c328fcd8e77900e78680064d0c
47	8	user665823@example.test
49	4	219ad063ce2684cc5823f8f1e69e1081b45bbd056689d0c46bdabfac1137860c
51	4	f69e8b61422c562af9d0552e020ea261aec52974b72c3822b24d84d8e7d8f8f4
53	4	acebb00493ea91adb05499f0c6ecc18f239e915c5d048ec8e0b9ea5d1fa11ad3
54	8	user33660@example.test
56	4	0cdae7390ee30101766182caf314f4781b603e05bcd15e6384abe5865345ab5b
58	4	07577f3572ae2aefd0dd673b3a45a9c8d88e1ea9dc25f71d9dec36581b8ad3dc
60	4	cad2fe88d9798e7dc71f2e7bd1dd3550a0e33c1da994d3d49d87e0c403235354
61	8	user146414@example.test
63	4	7112762817aaa5878d65dc992d6fede70f7acf8ac5bd962d8d46b1b4ac93200f
65	4	bf1d2f005930bfc3936bd771ba09da2aecabc1adc67faa3fe48b8eea05f754ad
66	8	user145052@example.test
68	4	74e27e28a84a3dab5e0192b5ae686f5406e66d8d472a3ce4b0b58d076ea7ea2d
70	4	f08f45bce3e3530fc35383ae1eed0b354fa944f133eda8165eca9ba235adea00
74	4	3e0142d6e0d8d7f980079b2fd75cd43eb9c99607a98eec9d07668df4b6da0fbc
76	4	3ce366098f35b1917b773abfbd0ca0519f3920243764314f73a0ab6a3f324113
78	4	492cd0da1a27e3e33022537a216a88f9ee41fc154f99b8fe7a28713ea82b433c
79	8	user165841@example.test
83	4	3ecef5b4dd48361fc72c33563e19684ea6fea616b5266c0f125acba13f32764d
85	4	960af68184e937097b30c10777ff92a6674440c191d5965831424192a36c0ead
89	4	7a4e781ae0fc5590f0c93b5efd5d2734bbc2d7e4712ea145892fb1af98e08be1
91	4	7614a26c2a014109109464e25676e84ea5d02711ceeb2636e78b25027b7e4b36
92	8	user380613@example.test
95	8	user594917@example.test
99	4	dc7aaa021915fe10dd6cf3372483d5d989c4e8c50112e85ef2394b371385bcac
100	8	user691799@example.test
102	4	34fd1294e11298bfac157ff3df45d8263c94b4b2c8dbeef422cb65cb4ac1cf4f
104	4	fff14ca6310af9748338937f3579f344d205c089b9092c81a7f6491ec4c3bd84
106	4	f7d4a510001dd87d62142f47c3340eb6bc6a9f099d6ea6948f3b64dffc3c04f7
108	4	49ae9c7e062820e4d50f6d1906636eeac7a57248acec2ee92f710a6f6f828b72
109	8	user235613@example.test
113	4	a8dac80fe372e70d8187665a8584da2c4875f09ad2b7a82bb2216b18f477bc41
118	8	user701475@example.test
121	8	user980958@example.test
123	4	2165ad44854bcd88e4146683669bf23fb365f9a203ca0910617a4593f2d01752
126	8	user451990@example.test
128	4	d6f3d30a9d4e4aa8838239f07c483d8767422b842014eab57bfb3a9c61dbfd72
133	8	user470406@example.test
135	4	708caaa322cb64e98d6c389efdc9132b431f0a241fab46138b4ce07c044e8468
136	8	user968115@example.test
138	4	c85de5c391ed3d17924f93ffe5a3aac1552cf512a70cbb38f51e5f85fb3788c4
140	4	d3693116dd2a0fa15988a60ee9e18476f3bd3423ef2d130ef957bef0e7939ba6
141	8	user97794@example.test
145	4	fb1091c8949198da6f198317ad3e7a0758511d1158fcef7d1420f2df9959c85a
146	8	user2261@example.test
152	4	d9667df704bf1804ffdc09f2b2dedf2ee08ce862ec89d22fdac1959a11250312
153	8	user228276@example.test
155	4	0a4473466604ab754a784c208ce22bed9378affec9cc3ef5acd16472ba14c66e
161	4	b59edd33ecfae7d103078ef3e7e56c663fe9ad76d4ecff0b5d9d7356ac564364
162	8	user903683@example.test
164	4	ebbe4c79cd5a60d9663827dc1cfa3c5a0c8f65e8368152cdf0a779c4dba0d1bc
166	4	babbb5b19c0ea8c95b529a7aaca4ff0f9b1e69e6e3b87439e3453fb91535f66e
168	4	5d1f24de326d96a98cd2a7658d3c1f98b2ed51de314bddb1d97929ce3a54ef56
169	8	user702259@example.test
173	4	6e7463f44616d5f880ab44b9673691927d59ab47c564b81b9845a8e33b1fc248
175	4	d08d8fbdc05df3b6812ab6eb6892a2979435ad6f3289968c7cd1f57fadd90661
177	4	50a37baa68ffc6995b0483192e334412b614a8addabfd15204f5abcdbc19ab35
178	8	user365963@example.test
180	4	405b86440edc65b996294d73298528af2595f1f1b0fdce5a7b6738d0deb49c5d
181	8	user874245@example.test
183	4	7767a25be35722abef391c083940616ec9b4513c7ed134487f832097b22bff88
187	4	98e7cb3dda7de742ed4c872602ff295673bcf3581404cfcdb702908ca278d5fe
190	8	user580098@example.test
196	4	30d6b3014ca0c1919a2632ebd15d14d59b979d5769563453cc03e18d28174056
202	4	302a91d51740b16a3b5d8b730974b4f062cfe88845cb033a7fbd938cb1e7c4f6
204	4	c14548e648356d2bdc2746d15b140b39eb1de2276dad481ae0d02cbb33776801
205	8	user990958@example.test
207	4	ff2fa3543279eb1aec090805af96b8611c8e3e5bde68bcdb4ccc3fdc2e426f2e
209	4	3db8bce6738325d7fd4f4ce509147fec8c64a6e065156c2a4866c093598b1ee9
211	4	ba1464a58a5e4983e228bc7b9624c4e0148a8c6bbe01eb8159ab59cd7f1c715e
212	8	user107787@example.test
214	4	907a6d6f9db3d543bdd05b499fc37691262e0bfb97f1b151baa435e816f24970
216	4	2738e9d502b256afd7866fe33d7b58c580662e38953b432f881992b1f5ce0b8c
217	8	user170396@example.test
219	4	49600bde5a7562145a6b6851d76992e36404073a5da82689b4d44e8744b165ae
221	4	bb0e22632ce6db2549fb51de723985130e61e6ec0f31a8b84441e14382e89c37
226	8	user493555@example.test
239	8	user919642@example.test
245	4	83e4e82efe2d54eb099f56ed021e6f435f8b72fa8af27ff163f4009f0b77bfb8
251	4	e847427222df905b589aa0ad7241140492611362f6f0ea7720b1ec34557017db
254	8	user696504@example.test
256	4	00e605d5963d9d816f8e604a0949a6fef6a022aea129784d336dc0cc29d725b2
257	8	user943768@example.test
259	4	96442e3548b5d4299dfa8ca4fd80f5f2c40ec37895933680c5dfce9505da4b8d
261	4	1d78c5fed37b52e7dd5c6fccfd80945fd081bf7af7634271d73be84a80f040a5
263	4	a791ef11dab504dbb5a9fd3bbc2e98c6b08c97f41ae9ab4e36ced24910484962
265	4	e8f7f25c831bad980f655c8846c16336eb110dea6c46cb638bcaffb905033871
267	4	e5b391a1bee2679fac0ab8fc062f650289fa3c6fe019b5b86a26e369a9a7fc10
269	4	57c9af850bf2a62ce25f2b4b438a414f8df21645c892be230c2b9642e8ea3ef8
271	4	7c8e75cbaf1e187366743baa7448a94a2ab6d7bb210847c28821fcb96a69dc0f
275	4	8bb482fa163505ac05194b50f459df397dee71eaeb3fb8b0e834827c21d61c41
276	8	user25612@example.test
280	4	98512e324275c792d12a9542b12d852dc936d8cbda6e8a5d5f072ccb1e0ef36a
282	4	14c1e69a192395ae22cf672f24c17b6b1409e7e475c870adb7a75981193e66b1
284	4	e9e93de61a667a0a58e6f23e0bac6b066da34fdfcb7bcf6a1bf08acfa2f4d692
288	4	80b477f26b0f7402e7b05462abc26806e99f3922e6917748d02c0b992725277d
290	4	e60f711142d78b1fd66c6db830b86c4b4e4f9b66b328ddf83481c37178f1ab45
292	4	e8999661a73ba669830682667ca2db7f6a8c0e2001c098e4702ea4f5452293fd
294	4	94f91da8beb8cc0a7875313730b81810190e94d3df31ef04ade64d930109b5da
296	4	69337863e0af66062e9618486c28e69165fbf88d94774fc18c98dbfc3d9a8cf0
299	8	user668637@example.test
301	4	407d57e2d125957dd3d134d1a6e6e023a531f1ee75a590cfc99757afab12fbca
303	4	a038ed105cee1c58a720338c3c98114a909bddcc99401887c1a5a589dcb82bdf
304	8	user352162@example.test
306	4	73a9e8c523315ea965580ad93dacaa6d2db54bbe318b009cb6d676015c85545d
307	8	user401642@example.test
309	4	cfbe035d0871b04c2145c75cb959e5c0be8b7457a952809f87fd5f586159f76b
311	4	6e4e911fa3fb1f2b55cce3c3b264ef5c72f60427ed4fbeec282b7a847cad940a
313	4	0a53eeed6f58b37d0d8b3f8e9ab34abcc23191fc8fdcf3847ebddc373b293511
316	8	user368846@example.test
318	4	8a41baf0697616e4cd20ba2bba7ae68addc2b4f8bf98c96392e5f61f949a61d4
320	4	a4835a7fd7bcf0057919a9c8f05844a5138af97655694fbbe063548d3b938514
322	4	18d1799851d073d5fa82e66affd8d585b23f52c9b430cdad24afe4092e5efc53
326	4	87e17037652fb849209e46cd4a2f12e7e5a4b80200409eb29f7c4c08e1a9b770
328	4	1d02f3a1bc4f9b70f4dddb39c114326be09941dafd4cec914d0a56ecaf891efc
333	8	user343255@example.test
335	4	a4697a3b06703c60156e7cc2ded23b13a3e8637dcd24f0c760fb1654c01745de
337	4	c82ce1ab774b50af242f4a0a87e5b4df85e5212c1e5bd1a304544f1b5541dcc9
338	8	user85885@example.test
343	8	user683415@example.test
345	4	a583ebd521d68d0a61271cce4e04d081216c5dcb1a6369ef705e8cf02eda44fa
346	8	user21370@example.test
349	8	user701979@example.test
351	4	e470185368ff5d66813b61742f7b286f4f2f86c643f51bc553a1cbf5e9a42785
355	4	604ff0b4e1ae6b4733a114487dbf695a6eed3e900ed78292011726dfb84aa6c0
361	4	81297ef5cd5e867e41c4aece70208fd815d6386e240d767ee29ecadec542d819
362	8	user731060@example.test
364	4	21517ee3f576aa1994b09dab77e1b2eea87138b807d63a87b9643a69dd2a61b2
365	8	user593424@example.test
371	4	391f23f659e4d7f31695343335d2ff317e2811875b2b42824fff6e6c357dd33d
372	8	user379782@example.test
374	4	2b47655138b08b9d5582811c6ed81599a339072aa4984acf578a23f94efac2a2
376	4	5b36fff93cf8e20af22699586e61720b2f0e59a993eabb29fe856733995ef52e
378	4	04821be07f4f8fddccf78320d46187a249d8f4a9b1e7691083f75128465ff01f
379	8	user893086@example.test
381	4	0740b9307e8eb78217a53fa04a5ed78302cb1b4737f717799ac34c5903143515
383	4	e1c6ab3a7aa98d6fff95efa7aae20d7d3c50b537a689d3470358c8e8ebf9c406
387	4	f52dff1905846ca71ab3455caabced80f314d902e1b203826222d52895477c19
388	8	user293244@example.test
390	4	b6e8f9956110764256eb852d862237ffe1107f3a91ef4f4342009ed987de7d4f
391	8	user994116@example.test
395	4	9ff56938606145236dbbfb2f8f3202a4a46497e93cb25e8771c8c9ace9d8d7a9
397	4	447993c58d518f6c322b964134c90d692288b2b49633efa3c6cee3d86c7580b7
398	8	user424046@example.test
402	4	8fa8ad61a12d9150ff1b9f364eb7a76627623bfac7bc786ff3864828090dbb64
407	8	user756322@example.test
413	4	8e35631a9e7ae5ae52dbb8a519d95f0307670790d014525de530fa744dca8bd6
415	4	f820fac646ca2f4d4bcebc579a9492719e94805e12b9edca94838256f1d80091
416	8	user378412@example.test
425	8	user298152@example.test
427	4	1cda870c134582196dddb5a4d83ae4ed1a5d7321534857b46c43fb17c443eab6
429	4	e7555614b35cd1a0beaad64587b360a0200b0d955e77c19a952c7a15a326f14b
431	4	aa30a452a1cee3970173baf36f19c371fa8d00bde882909e9c28eb60bfa641d8
436	8	user585182@example.test
438	4	0c2c8063e4dcae59255c76f2f12f9ae6a33105ec971c160c42c206e04c19d059
439	8	user547958@example.test
441	4	fe9fb689d43b6faf077fb6c721393249ac4300009edbff8109d5f9cd5494d609
445	4	6ffdbd9a355fed2aa7f572842347118cf59d05b42620ed0ef121ffb21563ef5c
448	8	user251517@example.test
450	4	cc3e5174e32c0e7c1ec971b012722f809c9b9e3ac2833c170e573febfa2b897e
452	4	43353ee7f3cddb092a2ca8dd6dfc01022fec0e6da6796909f18de87eecd08997
453	8	user296452@example.test
456	8	user277406@example.test
458	4	0ef9b4c601e7cf17de246405973cce65e9efba530d2f42a6657d6d8a8e4fcf72
461	8	user278536@example.test
464	8	user322555@example.test
466	4	ca81b2e898647951b9f6fae4a51336c741be7c7129d9f6815f8c9a6450cb9d2d
467	8	user130395@example.test
469	4	98ead5a8a983d5a0b82c8986c64e9c87361cd7b7587840b353de14dbeab7d8c5
471	4	cde48583c04d255bccb929ef1540a277cbadfd2336d410a3bf7ff5a173794fc5
473	4	2ff185cdc65c3f5e3b94a40d7e4a3dde0afae0fbc556aa51e6d4d7e72c1dc0b9
474	8	user240045@example.test
476	4	72608b4c2b1d8e57130db86b47695c5c1c5b9d209d109fb1e923a51f51225e3b
478	4	1e95766f8c5d4a94939d84c58501566182fb2dd844efc1c7e6080b8dcb8b5adf
479	8	user544174@example.test
481	4	96aae08d07142b12f1597deb99a2ede1ae357b24c7d60502df94ef683631865f
483	4	7232ce16377ef40355e7d1916d7faa82d3b9ee80fd5f2b17caa10c568657c556
485	4	0ef399c79daddd842504380d59d7b08515a5318753c5d1c9c541028b26e1c1fb
490	8	user264660@example.test
494	4	d72d14f336fb61fd9988d7a3af04974bc37cbb728dbe2459c9436532ba6119b0
496	4	ebf94e6d6e2a03b1733868bdcce86bbfef5970625b7ed551652c71e9d1b8b40e
498	4	5fdca94f8b67451e51ae3992b5c8767bb52696b7633aa3b779144ba298360557
499	8	user575899@example.test
501	4	301172c1c1423b120cc93d2cad2b8e29210a50fc832cb94e98c8c3561e8d3895
505	4	d0c739845b5a8c2d360dbb5bb79ab21a4f2c054e8198fdddfc8d442eab391910
506	8	user427810@example.test
510	4	d4f355672468dc62e31875f4c090cf49f7bb8b6f27cc9e5be36303b15f70a8db
512	4	6d917a1ad8bf3dd85651b5d2420c4c2bb2f7d4e878a16e42760b50f9c5bf7024
514	4	828af530ac76606034f062cc4abbf10e02e13626ff7edf6e1286af85998af4fe
515	8	user578044@example.test
519	4	ff99a77acdb277ac9635313d6791f07288c62110d51e5f1ea95a0d9c521a6243
520	8	user810209@example.test
524	4	5b9ea90df534daf6f5691f74c841d48f4c9210910345af56c6d93bd229f198fc
525	8	user615449@example.test
527	4	2d8cb202e260fec4437a64e616164a20efa2649a461c69794b4408cb7a08f1cc
528	8	user564743@example.test
534	4	d93dff70e71348d136f7a1366b8c60e0a8a909023add60f3289fbaf5ed88c62a
540	4	33013d9dbf2c9d0a46ce947787c60435e8a8d7ce4535dbeac62c478d445252c4
543	8	user886089@example.test
547	4	2941297a97a43aaf166602aa1da0600bd99236ee2e130d71c4bd774ceff86b75
553	4	81da9407c4c5269856ac3b715b25e0b97acf8645c825c5b1e1b86a308092036b
555	4	12422bbaa912a539de66bf377279211d139290f246050669c89313024fa8b4bb
557	4	58141315ea755edd842fd24bc1cd7fd0a835867ee9c1a77fc576469c48410602
558	8	user661821@example.test
560	4	df41d5163a9bd22833b86b61722d9debceb26c79c0e606c7daadbeb4c282f357
562	4	8b4871f1f2983b683719b3e4222701d0231bfee9822368c0e4226d7c8aea73cf
563	8	user174447@example.test
565	4	412f06844b320a70bfb10b3b0333d1a77860e13ecea7f8854bdddb97095d8c40
569	4	38c9c111c469d73b92c16f525965baa22d3592156506c9d1e08dbb8b02a187a2
573	4	2a2c50b440bf29ef15f992187b3f65de629f6dcd6d64819786fe05669d7796f3
578	8	user843719@example.test
580	4	2c8fad7963e184933b5f13a060c93fcd62fc888e26784c56595ed5fa6453ff85
581	8	user463188@example.test
583	4	fd0c58d9e6bfffde824a4e2ace60132bff7e7e61dd5dca302498e04f32ddea66
585	4	04e40918dad288c98e65551828a8fd6b864cb697c3f54e8af8a54760f35822bf
589	4	fa5889189e423b7c10d8c07a16270bae84c6bfcb135ab118452aee1864a10a4d
590	8	user870358@example.test
594	4	47ba27e1bbc1f348c112254a66d1cc0e7856f54c4de79b21508ee02c9a457dec
596	4	b39437c0ea55452957b3b8192acc9fb01e297bb4847d78de8949c1fef17afb77
598	4	a5108c82dd5474950afb86e7ce84634f2fb563b16694bc3e8e533ed3ce0b09ef
600	4	733924614ff145231b3f4acca1eeccad7bf58b69053370f388626ca75e4e2a73
602	4	3e60f852af51d4e5bdd6881cd67c18d8df2a4071747d635858c92a62b1d035bf
605	8	user783791@example.test
608	8	user565611@example.test
610	4	dd28651b1b2ad7960f4c503b6d936b252b482e166d4a0843ead99b2f6c9e549a
612	4	b8f8f5c0eee740e143ee00fd0e78126519890a9c6c488dbe6fed345b4216d7d2
614	4	a33ef9a72a461184d579731f0cae77bb7ea1cdfe4a0aea404a8dbb6c5569d3c5
615	8	user78958@example.test
617	4	da40b3c1dc79b8ee7483b3e70d3ac71c1c253f9d14ed2ffc577484ffde23fd83
619	4	4e35901064b7b26e845211c00f6e250100ebb8e83813de15b2097aa8c88aa456
625	4	ebbc0cf0d73823c2facf807958b387f17edb79ab1bb8ddb5b96d771435ddb434
627	4	b84ffd0d977d9b2381ad9ffbfed25c95a122fb82c8d1390bf144adb90c3d2b52
631	4	f70bd37610d90378a9d2d5ececba4711e4cb9b9618e74d84c3459dd483ac6aa6
634	8	user39020@example.test
636	4	4d35cf7fe398278ffd62cf19ff4c76cad6516e2c7f98f8e9ebdb1df5490e1643
637	8	user563659@example.test
641	4	2938b9e093d00fd21511cd633ee203e2bb3999c48ae3f458193764034718a9d0
642	8	user435038@example.test
644	4	e3ba49f4ab314dafcacf49cd41c1854a1e0acb25629afd51b3011bb0a9f1603c
648	4	9f2562075ddbdbbe7338fea8fb5c1d8f3e606a4374bcdbc805f21bf04d83fb68
650	4	0a3df64f08554491624e6513cf3c3e6ab2f58681d1b7a911186905453ccf268d
655	8	user670557@example.test
657	4	2083739bd1217b4ffadfb2689909584b458e0875b4e5347aec95f6de09958970
659	4	d7e4b82715cffb80b6891561f3be1b7e0a02a7bbb7598422c42ad2f7af723aeb
662	8	user911942@example.test
665	8	user944276@example.test
669	4	78dad7c800b964dd36e94cba3189288dbfc2d2b43364c89374592c3ab97e743d
671	4	e5698661cbb74c8fb9b217c82bd084af913c5e1b6a7d0f26e2e51844dfd13b36
672	8	user828359@example.test
674	4	7a3bc78157668eea370aed835494e48a9b0ff15510348849a9cd41e944391a35
675	8	user132916@example.test
677	4	7b6ec52fc1f6208591cfc420b6462da509b4c77ffb883762c5c9d6adf5cbf708
679	4	ec6db6f36631e440fec717a12122d256ad12797c0f395fdd82efd57faab6c0b5
687	4	ca723663669e2c72c784f252cb7622746a14d4bfcd73b9d758376bd7c046d43b
690	8	user637847@example.test
693	8	user663830@example.test
695	4	d97928406f2f3616dc9c8c5e721a286b0a8d11d3ec6ae51c64b0aed9484f71ed
1394	4	7aefc71cab754f362122109a9065473f67459e768a865eadaca6ee5790c21bff
1396	8	shop2@lab.example.test
1397	4	f6cb350af60b88ea74781f41f9c57ef4b8eef8f6aa83f7ef5cb150bafa85f2e5
1399	8	shop3@lab.example.test
1400	11	tb1qlabshop3exampleaddress0000000abc
1401	4	1e5f519737bb499cd3c4996a92849143a595d3d26db826bef711c729f520a1a7
1403	8	shop4@lab.example.test
1404	7	UA-900004-1
1405	4	35e29c4ed71aee7503eb7eb5b0f6fd21a3257c2310e44f69884f13902771b8c2
1407	8	shop5@lab.example.test
1413	11	tb1qdecoy815e3b8faa1837f8a88b
1420	8	user800582@example.test
1421	7	UA-201414-1
1426	8	user659177@example.test
1429	8	user693385@example.test
1431	4	17edb6d7422cde94a1bdbcc693d489f5f00473a5644cd2cbb979a3016d765475
1434	8	user279947@example.test
1436	4	05d92280b7578e9c85b7843ff0b3c83283dcca9a39bc7862a89ea5e679e641a4
1439	7	UA-961722-1
1441	4	0e7e258a545ebe2ca85623a595f82a1c5ea6d25f828b92923d5ec7fc9a094bbd
1442	8	user957493@example.test
1447	8	user588638@example.test
1451	7	UA-149405-1
1454	8	user713537@example.test
1455	7	UA-500156-1
1457	4	025cf5e1a3d2c462a5f8035580c77606849d74d6204811a7cfe9c636dd309ee9
1458	7	UA-855731-1
1460	4	d23d886d961038ea8d5bbbf72f2e520660b796beeece3bd23bd77fbb1b36b7fc
1461	8	user672098@example.test
1463	4	94e3b014ed0664376bfd7044d08b8286619ec6e8359a9e20f27ea7acec149dc0
1465	4	bb878593044c7e029ec434979c51efc981ef7309a8cdc497cf2be5df01aa01d9
1469	4	46a5d967fdcbafdd3ee83c2c415e66f749b26d9c97de22c3ca7549841839de1c
1473	7	UA-609597-1
1478	4	d3b0e3fce8902dc4d29cdf6ba5afdc8b171a9806ef1f6ce5bc7d9b4ac3b05c46
1483	8	user354509@example.test
1484	11	tb1qdecoy96a43ae8cc938dcdcd03
1486	4	f13e48520a6fc074b8f73b1111c99f6305f2930c3302d24bbebd85ebb969b1f6
1487	8	user32939@example.test
1488	7	UA-349565-1
1490	4	5d7411e0fccc5f4a224257b18f8de5fe6b60d11c46ed9d083e6452bbacf5d15a
1493	4	f10375bf0a8a379b7b7e59c0ac82853b139e9d759d665ea5e565c85ac897a372
1494	8	user101640@example.test
1496	4	13a9c56042f4b53eaa018278b11d5e63c8bd716544d23fdc3f2f2bd895c16769
1497	7	UA-522179-1
1499	4	d8d478dc032c285294ff9c08d436c1bad32a3af462359be3bfa7a026eacd9252
1500	8	user562337@example.test
1502	4	3d778367ce2623b932e071b43e8d75479bd626119b8cd0bb50bba46e9499d553
1503	8	user847273@example.test
1508	4	5e33ff56eb978726c129069d6aab7fa22bd8c833daa636165fc4f0f6e29f02e6
1510	4	aea0863c728c3d6778e3381261a841bf57593fcfc73cfce0edba42f0dc28b0f7
1516	11	tb1qdecoyeb5c80bacd647a0ecfea
1519	7	UA-171262-1
1522	7	UA-185965-1
1524	4	4ef56eaaf975213bafbffa199b4b7d3f8b6d7026d2455168869a91fa00b95e09
1528	4	1bc0c5b38af318145309b973fa277918fd9eec99b7647516fe17835af8671086
1529	8	user651333@example.test
1540	4	5d24d40ebae1377aad398db2128f668b15837d4b4c936628b2248c4a8ba4e1a8
1541	8	user665047@example.test
1543	4	8164d57891728d322e5a317d6906de076931f30dcfe297c7f8b1905ffa1d7c9b
1544	8	user444152@example.test
1545	7	UA-449759-1
1551	4	2f9ca58f40b9b79eadb133f7ddd7cee8a804daa5e7797ec710740fddca19769d
1552	8	user133637@example.test
1553	11	tb1qdecoyeedee623a6895d59cd2a
1558	4	c2ccae0f90d2e79defa1f8e2cd5753ae6d65d7a69f7f2265743e779ad43a36e8
1568	4	48391304e2708ea748379cc767237bed303b3b00044d7524cdaa79325399d3ff
1575	4	2e1c0ffe159749d5403db7053627541142798dff5568659892f5a31fefc4f1c2
1582	4	2418e2e0a1307797bbad7f33891be9cf1aca44482ec7267c64de636b6005e400
1586	4	8e1c802b65704cdfd05102d3e3445e850c9c1292ea7ed80ae8d27eb4d8efde8d
1587	11	tb1qdecoy6e0d35ce884149732d6c
1589	4	3e0b009c9e5768bacf3d45f84b4d68015dcff858489f588624273cd4c62464de
1592	7	UA-887625-1
1596	11	tb1qdecoy9c7c79a28903fbe33b24
1601	11	tb1qdecoyc521dc45d539c03f3538
1607	4	fb423005f5ccffd5b01ca212a902c2bad226997d3752c63771f95d49e8fcdf14
1609	4	827b82696a1225bab4da8d69ad0f004b5631bea4a85046cb2e8a525ef3682d5e
1614	4	611aa8ef75c070aa466dd3521d4574ba42b0b299683e5b36bdcbbf748f5b4554
1615	8	user299608@example.test
1620	4	41af0a660c0289e1fd83068b1c3f9506f4dd5941719a7169bd6bea04570a2917
1621	11	tb1qdecoy63b46b8e869fd5385b0e
1623	4	a22563166b0aa170eb6543486635aa0095b7b4a72a43d3c9f03768a3ba7fb317
1627	4	3dc6d7d43ebec70a8c7335cac700534220ccba0ad8cb2ff926cce983ec01798e
1629	4	6abbcc359da360ae37cbf0b73f1bca9efa53ff004e626ec2041526053d9ea20f
1631	4	8e3d946dc65b630a29ad99eb870a6d54e1a910de8296f8ba05a541c8807f2747
1636	8	user342723@example.test
1641	4	4e49c44ebd9a900b7965e5b1a21d5b6c2d3859bf83ad2e84b7327986541fa856
1643	4	137b353fa4425030cbfba3f9f2f7bd4dad1ff175ae2e977f7c8068f7bb502308
1644	8	user159785@example.test
1648	4	ffca379c5b5a77c520e529c29fdf081faa19fc33626a246bd7572797be45c386
1652	4	267cbefe8755bbdb30f1ad10eb54b68e7e287ce1812e6602fdcd7ca75ae87110
1657	4	c55ffa95c003691ba4e258334df3c77710f610720a3302b50791b84f8c9d8147
1658	11	tb1qdecoy7d7dd284476c6b88f83d
1660	4	4ce66c25a4471a9e8158d14437e33725089eaf70b02ac794dece2aca7fd551e6
1665	7	UA-572700-1
1670	8	user836588@example.test
1675	4	a4857cad4d0fed6e99892097150a62b1cc3dfa26062adf17af7e6763ceef033a
1678	8	user725392@example.test
1680	4	1da0b0b8c0ca5decefaad835a4e3c566823f3c143bb5dc4f02e3ef60ef480b80
1683	8	user126517@example.test
1685	4	af0bd8a4096c69ae782883fa348dc905dbdbd58420705d053fa5952584c9aa99
1686	8	user774484@example.test
1688	4	d51868f6f98edfd5d8fbba2aaaae7f8dc6105a627be52435fbd6a2f9421b3437
1694	4	503c712d9c74645ca878bf1aa07ddeebb8312f1e8627d3a71bd4e0b3fb1a1870
1697	7	UA-615633-1
1699	4	ce75dc140460fcc60728dfe96044abca06ed6342952c9af89c67424d32570ce9
1700	8	user850545@example.test
1704	4	c32b8a063991f2ab337e0f55f478359502c5b10d3a3fd0cab9b1136a02df4d4e
1708	4	92f34a66af89b5ec39a62721496ad147dc2377f5a0f790979049b4834f755b7d
1710	7	UA-102805-1
1712	4	292d048b05206640d2c70d3a2ac72a3150f0d763d4be5104097863db17932ea6
1713	8	user242721@example.test
1718	4	c11ea2e1406fe2d897d9fde5550072f3281cd154542dd29a2133f558b93bd9f5
1722	4	c896e1aa5eb3927703e2108e4091a2db1079d7dbab2cb2eced550af0925bf725
1724	4	68e05459d754f2c05f3cf0adab7992bc4462fd003e58d2efcc6f96ad27e2f390
1725	8	user453015@example.test
1729	4	93ffc68d9858138a805330400b84b31308a1f05120343cd3a727ef7edd3b5304
1730	8	user42186@example.test
1732	4	223ba1f64a7ee600158e8e044b7237d932815bbdaeb406e6031f606ac2bb9db5
1733	8	user613763@example.test
1735	4	0102879ff93580256f51a0ff5e8f93a7c9b00cbc3eb0bf203848fa4fd3410f28
1737	4	1ab5f4efc5b060a75db50acceae9c1b1a8f2687972b8bccc1ed7d32fd4493fa9
1740	8	user121553@example.test
1743	7	UA-643623-1
1745	4	f4f6610a07490f83b918d8a46d5adec0598a444df1fd0f6bfcd0aa7551bd43f3
1746	11	tb1qdecoy218a8c99a894445dcc38
1748	4	95bc7e472c4871747b926cb1d814f0cd4827ce5379bab6efa24dd984a4d45a36
1749	8	user660627@example.test
1753	11	tb1qdecoye9b5d7665cdafe049059
1755	4	1f0c30bca8e77b76fe644fe80b84e7bd1ae6f2ea3099c39349c7ce805605d8e4
1760	4	1ee5e9f5a05ffb4d51122c09e5b7f92ac041abe0b3f9bcba4eec42bda7b40b7e
1763	7	UA-861319-1
1765	4	d98dded9f9de4c204024a1f375efd069c013100807d370bd374b5d426370ebe7
1769	4	18fb27ddb1353e5dcb61a5e5c7339dcf7756b8d4927f7fcf08f306788b37334b
1770	8	user401575@example.test
1777	11	tb1qdecoydef568f45bce24e75e8e
1781	4	7b99508304269012c5a2f7b74329d7aec288546dd857cf8e2272e2e3abf95c43
1783	4	9023366424cbb3e4efde599592baf5eea3601a5b8ec4bf35d442952826f5d0ae
1785	4	97212a5921c84450a6817bb60af4e27bf07d4c25b3d008b9b5716e8c9b2e80ac
1791	8	user375877@example.test
1793	4	bc51323cc0d83c6a47ba33824736ad09b5ce25255e1b99110425aaf65f317327
1794	8	user183574@example.test
1795	11	tb1qdecoy9ea561ee6c5bdeef580f
1797	4	ca1434c3bd91988087b4b8632549c4e068f5f6c4fa01ad1dafc694b5a12dcfa2
1799	4	c897c63de6f00b2a7c44f57fa61bd7e5286d15dd76a553d9d5a6fec9f632ea36
1800	8	user573150@example.test
1807	8	user733248@example.test
1813	4	b9ea4a57f619f39670b7f2e426efd94cf1bea4ecb000a392905321035083f3a0
1818	8	user953814@example.test
1822	4	a840bdce722afae49bca7bef3123f5cdcc8defa6a506d030be0328177c57668e
1823	8	user864750@example.test
1829	7	UA-662636-1
1831	4	47ba76b482255ea098850c541d1dab9aa5ce093891b1c3f8d85c5dc6f4c22256
1834	8	user26241@example.test
1836	4	d7dd1f08d93367134dc1af22743ea3da9ca54d7b874b627d4f13817bb999d4c0
1837	8	user863875@example.test
1847	4	519fe486ffa24146fa172e2105fb2d29cb57477cb048c279b38d2f0e29196972
1848	8	user388529@example.test
1850	4	0a8b52520b22cd5775496047fcbc8c5d003ca0c0b199ebc7ce03d7d282ffaa71
1853	8	user128094@example.test
1855	4	cc66b11c231da87483ae6ed3a90187b1a513d485c217e4af43cda7765e5c61b1
1856	11	tb1qdecoy3e5a5560db22c96b5edb
1868	8	user441410@example.test
1870	4	c8883028d0c54aa75fd85360a455f78b781adb72ca874020d845055135540e30
1874	4	4a1b68c81c918dfb2e133f416c28a68ed342c343ec86f31400a776f1f655f1a0
1876	4	9b1b75da428368b90e11f36a677b36b9d9980f0a08dd1a1a22a0b6ce52965f7a
1877	8	user84715@example.test
1881	4	e368bf1a60c78292022e4f8a9f03cf56538ca01b3d219b548c499d0f8c3bd100
1882	11	tb1qdecoyda501d4a3d81b3a7d0e0
1884	4	d25b2ce825fa5fbb1e1fb5eb09070c8639b7dbed6ebcf4cb61a36cbf83842e39
1889	8	user967820@example.test
1890	7	UA-189511-1
1892	4	594ad5a368fdba2d51ae0622a7548a0b196cc1586f4aab238c21769b7931b9fc
1893	7	UA-688866-1
1896	8	user370775@example.test
1898	4	194253528ce9d95f01c9febfa28d4ffea58fe22a6179c06244455c32f12f2469
1900	4	f1489c2292ab162945d2427abff57ebebebd683276e8853348a036bca2d84f4e
1904	4	e171713cfecc6e2f4caa299b5c79d80ca233ec8aacda385a22c07c71a8aa6360
1905	7	UA-789786-1
1908	8	user799445@example.test
1911	8	user689276@example.test
1917	4	3efd8f47ff1bb2afb54441e0cb265d5d353c0b527870dde37761cf4e599eb9fc
1918	11	tb1qdecoy716f45a8882914e286e5
1920	4	3179d31c5cd08bacddd9ab8a7f3f001e33fc9357c95d0a61558229da5f5cd4c3
1921	8	user537235@example.test
1923	4	a3fdbee3d9f225e4fb41ab4c9ed4f2ced856af2d22e0960fa8a26bf38a824c9c
1926	8	user991245@example.test
1929	8	user521547@example.test
1931	4	46bba5184eb4dee8e37a41fd73802b44396b583440b28f5055d2e2b20e96a9ec
1933	4	27d53e88e2ce08bb5a6d88c92277c7c847cf1dba6af7734ab31ae59efe4b0ebb
1934	8	user965909@example.test
1935	11	tb1qdecoy6de59364f3d05024bdc6
1939	4	bde7b77a460287d0f2b3f5211cc92842cfc40c29d701763ee895a9abf81554b0
1941	4	4d7b5a84e0013bf01718714ebe24e0ba6f59f7e262b6413679f10ac86760c308
1943	4	8c73c46b2b7989a650a99632be9462962f192f75acd58a599b705cb9c0d4c5f2
1948	8	user631662@example.test
1952	4	9d977a6ca45b00bb13bb0eb6c116f15d87ffcab885fe6adacae271a9fd9b8a34
1955	8	user463689@example.test
1960	8	user675982@example.test
1962	4	882505414e14d0e3adda96e204c51d678bd9909052b340a3c3b6184ebc7ee318
1964	4	c32888c6239989d63e4a0d7a4dfbc047e20d32385337eed8af9afe36cb1c3589
1966	4	4bb35b5a28e1238cc4b32cb1a1f206bceecf5664eb8d9ddfe5171473b285a8a5
1968	4	8e4c515ae41342b7f492793f8692a8cb873f7e0673170ab76394e86324f8da80
1969	8	user459023@example.test
1973	4	0d765c459524a1ac10ee5212d227ab8d980044f0407c5acdf9726d7597958404
1975	4	697819520126b837e273202987e730b4ec1f38c4568635012d19cdf286bee653
1980	11	tb1qdecoya4bb606e0e1c8f158449
1982	4	161edd235d1c7671175dd6b08b7d679111e0b1e774847ef716e7073e2f67f2c3
1984	4	dbbdcd00c2f50c74e83944fff42a0311f35157869126b083a1bb1a442dfd6060
1988	4	d52223780aed91c4a2cebfbf8a0fb4824a909663d149eec9a8fa08d10d6bcffc
1992	4	bc4968a03f11682aff3aa3a5113a3001cb8689fc8ccfab89c2121488f90bc9d1
1994	4	f13e0457bd61f0d45996a6738f05e75219119b6def47771bc88a3b94945be8d7
1998	4	99f04ba53cf6501e730d475430f60a0077b26ea12c3a0457ae39498ae955d074
2000	4	872c862d0adbfc6f09b6a63cded8f4329e98f0489ab9446773cb1a2391e28d16
2004	4	ef4b340ff53480f07e7c9c7928703875b176bef9f1fc29614085c789d4c1e7e2
2006	4	ebd1d72bd9b611886d7f2133f5d5a879b94dd1b5a3841bc1cfa2af6b5ffd57aa
2008	4	d4fed756d4ca3d2d103a9a7943c7ed0f0579fa239d461361cb79559cbf66759c
2009	7	UA-335445-1
2012	8	user749422@example.test
2016	4	96be72666671f5fb7d2efaecfb452ffd60eeae21e8c19709559b938c23c73436
2017	8	user268356@example.test
2019	4	60878b2039f482842d596e1c90607e3bf53543d42f4441142318fde66aa05a5b
2020	8	user315780@example.test
2022	4	23601dcc322920922f31bd028d1b1314736969d6d6c64a4614574e8db0232158
2023	7	UA-640410-1
2026	8	user450090@example.test
2027	11	tb1qdecoy92173d959e3f5a5226e6
2029	4	db70e09d0b3ef8195baea093a65927079ad70490ac606b872b20bf500e27fe54
2031	4	4ddaf20cb31d89a62f68f389e49d974b4f6c4ef2a5becf16f45c491be7499162
2033	4	6036d9471f11668f5cccf1ad499b237266d4a4cd69a939391230cedd485cd431
2034	8	user252839@example.test
2036	4	d4c3f7c3817feddf5b5453960972a982978a67a9544e0445bf40dfd3f79bf5a7
2037	8	user572537@example.test
2039	4	bdc37a0c04cf9c9081aaa0f390e741b3f48df22d0b7a6a9f0f83e510f1feaa1c
2040	8	user141404@example.test
2041	11	tb1qdecoy752af1901b7ec6b469ef
2042	7	UA-311383-1
2044	4	b778fea08a410a04ef85357646044e34b0a96bb3d4590c62354d05902fc1be22
2046	4	f8460078a47d5ee6a9ef6fd8fc1b3db29796a3b037c304f4db6c32cfbb507325
2048	4	7869ab73c6f477a8af7bc7b7da244457c4ea15bea96b9f69799352f94eea9b24
2049	8	user385897@example.test
2051	4	8863073bfd01c091b2b056e58f142d4047042f306d13bb72fc8d27ae1fe743de
2054	8	user445121@example.test
2055	11	tb1qdecoyd284febec0db9a3a6103
2058	8	user693025@example.test
2062	4	e2c1c2785825f54ec62d5be2f885d9a9905073dd176aea354fcd6229e279ed01
2063	7	UA-803787-1
2067	4	a51dc3b9024a00af472455ce3624bed47998d31ec3e3b25654ad8b55da81be08
2070	11	tb1qdecoy732eadd702c92747b93c
2072	4	b79b68e38dc0c972570e767b7a741d04781fd023e752e604b615881c4055a3ad
2073	8	user384775@example.test
2075	4	1854d785fc0b6be6efa2e010db032b6a489a1279272662d1cf2a7da132e6bfeb
2076	8	user542896@example.test
2078	4	8c0a0120a8e6c5d70a82efb1517cce97eb09ce47a9a80646aff5c812d6bdb871
2079	8	user641600@example.test
2082	8	user77650@example.test
2084	4	64334cb7334674e6e034ca5893e003e0de5b8d6f181a1ac196202b43a19e75b6
2086	4	dddc2f2862eb20f724675cb1974d453430e4f1be5055dbc4ca094a3808b518ac
2087	8	user165157@example.test
2089	4	92942cdf8d715aa9c9a42e255b1688b699adf5d153d8a9668a849d0f3059c5f9
2090	8	user210744@example.test
2095	11	tb1qdecoyb788ffe575f665edcfe3
2097	4	53d8c22be0e999a4f38b80eab15b63fa91ff55d60713471545b275d5ea8db729
2099	4	23202bb0c5554402199f0b37c68378721a87151a198e424305dd3d6ed8836c90
2103	4	4eecc277e0801e9b3503ae2a741e6fb226078bf2bc805485998fc4339c1865cb
2109	4	233af77cef016d4e5707ee416cf9e0c7228248665ab84e5ac0ff891d136f08e2
2110	8	user987347@example.test
2112	4	88081ee84e6a93049da071f84ff8aaaebef9f2aef11beab9124724fdc4835a87
2116	4	e59e270ac0a7655562bd9bc8b7e8c423c4a2da33081b6ff0c4e5fdd447a8a7d9
2118	4	f71bb6062c516861da3bc2cb2cedc11a9e5aefeef0a07fb6dbdce4385ea2ca64
2119	8	user846568@example.test
2121	4	7268ca1422c799c1a787d49b28c84a34c9ac008143d3c7115696429b1f199abe
2128	7	UA-502810-1
2130	4	ea8a9c19fc3f20641bc40e77b171e3210493c908e2cf369616b9277ff1806216
2133	8	user539729@example.test
2137	4	8ff475428c82c0f1c5fd474bfd68eadac2fa6054e84e046758cfd003d07ba014
2138	8	user626544@example.test
2141	8	user112719@example.test
2143	4	48461e772edc645fe87a8dda5e0e3a37caa1dcb69382671c89b828c63f49a8b8
2147	4	77edac06cce5fe1802f441095bb501b8624a55b1d65660228b34acba1bd7d970
2149	4	79096fe4bf4dc051831dbee8b5fcf81362a106603e236f43216ca67fe9556dbb
2150	8	user631729@example.test
2154	4	91a715f901313172e87e1e5c91cc35780f57ce155de44c35a4d822ab289ffc83
2156	4	61e7161f1389be0993b47e692fb4df29b6548f3260f80a3325ba5f0329b34903
2160	4	59445525da15977d02d16a7db94e85a846f427cc2b2a2eec34a88c782f23fe99
2161	7	UA-597643-1
\.


--
-- Data for Name: fingerprint_type; Type: TABLE DATA; Schema: oniontrace; Owner: -
--

COPY oniontrace.fingerprint_type (type_id, name, description) FROM stdin;
1	tls_cert_sha256	\N
2	ssh_hostkey_sha256	\N
3	favicon_mmh3	\N
4	html_struct_hash	\N
5	server_banner	\N
6	etag_pattern	\N
7	tracker_id	\N
8	email	\N
9	pgp_key_id	\N
10	username	\N
11	btc_address	\N
\.


--
-- Data for Name: ground_truth; Type: TABLE DATA; Schema: oniontrace; Owner: -
--

COPY oniontrace.ground_truth (service_id, host_id, leak_type) FROM stdin;
6	301	email
8	302	template
9	303	btc
10	304	tracker
11	\N	none
\.


--
-- Data for Name: host_fingerprint; Type: TABLE DATA; Schema: oniontrace; Owner: -
--

COPY oniontrace.host_fingerprint (host_id, fp_id, port, observed_at) FROM stdin;
1	9	\N	2026-11-03 23:02:02.219518+05:30
1	12	\N	2026-11-03 23:02:02.219518+05:30
1	13	\N	2026-11-03 23:02:02.219518+05:30
2	19	\N	2026-11-03 23:02:02.219518+05:30
2	12	\N	2026-11-03 23:02:02.219518+05:30
2	1413	\N	2026-11-03 23:02:02.219518+05:30
3	19	\N	2026-11-03 23:02:02.219518+05:30
3	12	\N	2026-11-03 23:02:02.219518+05:30
4	19	\N	2026-11-03 23:02:02.219518+05:30
4	12	\N	2026-11-03 23:02:02.219518+05:30
5	32	\N	2026-11-03 23:02:02.219518+05:30
5	12	\N	2026-11-03 23:02:02.219518+05:30
5	1420	\N	2026-11-03 23:02:02.219518+05:30
5	1421	\N	2026-11-03 23:02:02.219518+05:30
6	26	\N	2026-11-03 23:02:02.219518+05:30
6	31	\N	2026-11-03 23:02:02.219518+05:30
7	32	\N	2026-11-03 23:02:02.219518+05:30
7	12	\N	2026-11-03 23:02:02.219518+05:30
7	1426	\N	2026-11-03 23:02:02.219518+05:30
8	19	\N	2026-11-03 23:02:02.219518+05:30
8	12	\N	2026-11-03 23:02:02.219518+05:30
8	1429	\N	2026-11-03 23:02:02.219518+05:30
9	9	\N	2026-11-03 23:02:02.219518+05:30
9	1431	\N	2026-11-03 23:02:02.219518+05:30
10	9	\N	2026-11-03 23:02:02.219518+05:30
10	12	\N	2026-11-03 23:02:02.219518+05:30
10	1434	\N	2026-11-03 23:02:02.219518+05:30
11	9	\N	2026-11-03 23:02:02.219518+05:30
11	1436	\N	2026-11-03 23:02:02.219518+05:30
12	19	\N	2026-11-03 23:02:02.219518+05:30
12	12	\N	2026-11-03 23:02:02.219518+05:30
12	1439	\N	2026-11-03 23:02:02.219518+05:30
13	9	\N	2026-11-03 23:02:02.219518+05:30
13	1441	\N	2026-11-03 23:02:02.219518+05:30
13	1442	\N	2026-11-03 23:02:02.219518+05:30
14	26	\N	2026-11-03 23:02:02.219518+05:30
14	12	\N	2026-11-03 23:02:02.219518+05:30
15	9	\N	2026-11-03 23:02:02.219518+05:30
15	12	\N	2026-11-03 23:02:02.219518+05:30
15	1447	\N	2026-11-03 23:02:02.219518+05:30
16	32	\N	2026-11-03 23:02:02.219518+05:30
16	65	\N	2026-11-03 23:02:02.219518+05:30
16	66	\N	2026-11-03 23:02:02.219518+05:30
16	1451	\N	2026-11-03 23:02:02.219518+05:30
17	9	\N	2026-11-03 23:02:02.219518+05:30
17	12	\N	2026-11-03 23:02:02.219518+05:30
17	1454	\N	2026-11-03 23:02:02.219518+05:30
17	1455	\N	2026-11-03 23:02:02.219518+05:30
18	19	\N	2026-11-03 23:02:02.219518+05:30
18	1457	\N	2026-11-03 23:02:02.219518+05:30
18	1458	\N	2026-11-03 23:02:02.219518+05:30
19	9	\N	2026-11-03 23:02:02.219518+05:30
19	1460	\N	2026-11-03 23:02:02.219518+05:30
19	1461	\N	2026-11-03 23:02:02.219518+05:30
20	9	\N	2026-11-03 23:02:02.219518+05:30
20	1463	\N	2026-11-03 23:02:02.219518+05:30
21	9	\N	2026-11-03 23:02:02.219518+05:30
21	1465	\N	2026-11-03 23:02:02.219518+05:30
22	9	\N	2026-11-03 23:02:02.219518+05:30
22	12	\N	2026-11-03 23:02:02.219518+05:30
23	19	\N	2026-11-03 23:02:02.219518+05:30
23	1469	\N	2026-11-03 23:02:02.219518+05:30
24	26	\N	2026-11-03 23:02:02.219518+05:30
24	12	\N	2026-11-03 23:02:02.219518+05:30
24	95	\N	2026-11-03 23:02:02.219518+05:30
24	1473	\N	2026-11-03 23:02:02.219518+05:30
25	9	\N	2026-11-03 23:02:02.219518+05:30
25	99	\N	2026-11-03 23:02:02.219518+05:30
25	100	\N	2026-11-03 23:02:02.219518+05:30
26	26	\N	2026-11-03 23:02:02.219518+05:30
26	1478	\N	2026-11-03 23:02:02.219518+05:30
27	9	\N	2026-11-03 23:02:02.219518+05:30
27	106	\N	2026-11-03 23:02:02.219518+05:30
28	32	\N	2026-11-03 23:02:02.219518+05:30
28	12	\N	2026-11-03 23:02:02.219518+05:30
28	1483	\N	2026-11-03 23:02:02.219518+05:30
28	1484	\N	2026-11-03 23:02:02.219518+05:30
29	9	\N	2026-11-03 23:02:02.219518+05:30
29	1486	\N	2026-11-03 23:02:02.219518+05:30
29	1487	\N	2026-11-03 23:02:02.219518+05:30
29	1488	\N	2026-11-03 23:02:02.219518+05:30
30	26	\N	2026-11-03 23:02:02.219518+05:30
30	1490	\N	2026-11-03 23:02:02.219518+05:30
30	121	\N	2026-11-03 23:02:02.219518+05:30
31	9	\N	2026-11-03 23:02:02.219518+05:30
31	1493	\N	2026-11-03 23:02:02.219518+05:30
31	1494	\N	2026-11-03 23:02:02.219518+05:30
32	32	\N	2026-11-03 23:02:02.219518+05:30
32	1496	\N	2026-11-03 23:02:02.219518+05:30
32	1497	\N	2026-11-03 23:02:02.219518+05:30
33	26	\N	2026-11-03 23:02:02.219518+05:30
33	1499	\N	2026-11-03 23:02:02.219518+05:30
33	1500	\N	2026-11-03 23:02:02.219518+05:30
34	26	\N	2026-11-03 23:02:02.219518+05:30
34	1502	\N	2026-11-03 23:02:02.219518+05:30
34	1503	\N	2026-11-03 23:02:02.219518+05:30
35	9	\N	2026-11-03 23:02:02.219518+05:30
35	140	\N	2026-11-03 23:02:02.219518+05:30
35	141	\N	2026-11-03 23:02:02.219518+05:30
36	9	\N	2026-11-03 23:02:02.219518+05:30
36	1508	\N	2026-11-03 23:02:02.219518+05:30
37	9	\N	2026-11-03 23:02:02.219518+05:30
37	1510	\N	2026-11-03 23:02:02.219518+05:30
38	19	\N	2026-11-03 23:02:02.219518+05:30
38	152	\N	2026-11-03 23:02:02.219518+05:30
38	153	\N	2026-11-03 23:02:02.219518+05:30
39	19	\N	2026-11-03 23:02:02.219518+05:30
39	12	\N	2026-11-03 23:02:02.219518+05:30
39	1516	\N	2026-11-03 23:02:02.219518+05:30
40	9	\N	2026-11-03 23:02:02.219518+05:30
40	12	\N	2026-11-03 23:02:02.219518+05:30
40	1519	\N	2026-11-03 23:02:02.219518+05:30
41	9	\N	2026-11-03 23:02:02.219518+05:30
41	164	\N	2026-11-03 23:02:02.219518+05:30
41	1522	\N	2026-11-03 23:02:02.219518+05:30
42	32	\N	2026-11-03 23:02:02.219518+05:30
42	1524	\N	2026-11-03 23:02:02.219518+05:30
43	26	\N	2026-11-03 23:02:02.219518+05:30
43	12	\N	2026-11-03 23:02:02.219518+05:30
44	26	\N	2026-11-03 23:02:02.219518+05:30
44	1528	\N	2026-11-03 23:02:02.219518+05:30
44	1529	\N	2026-11-03 23:02:02.219518+05:30
45	9	\N	2026-11-03 23:02:02.219518+05:30
45	177	\N	2026-11-03 23:02:02.219518+05:30
45	178	\N	2026-11-03 23:02:02.219518+05:30
46	26	\N	2026-11-03 23:02:02.219518+05:30
46	12	\N	2026-11-03 23:02:02.219518+05:30
47	19	\N	2026-11-03 23:02:02.219518+05:30
47	12	\N	2026-11-03 23:02:02.219518+05:30
48	9	\N	2026-11-03 23:02:02.219518+05:30
48	12	\N	2026-11-03 23:02:02.219518+05:30
49	26	\N	2026-11-03 23:02:02.219518+05:30
49	1540	\N	2026-11-03 23:02:02.219518+05:30
49	1541	\N	2026-11-03 23:02:02.219518+05:30
50	26	\N	2026-11-03 23:02:02.219518+05:30
50	1543	\N	2026-11-03 23:02:02.219518+05:30
50	1544	\N	2026-11-03 23:02:02.219518+05:30
50	1545	\N	2026-11-03 23:02:02.219518+05:30
51	9	\N	2026-11-03 23:02:02.219518+05:30
51	202	\N	2026-11-03 23:02:02.219518+05:30
52	9	\N	2026-11-03 23:02:02.219518+05:30
52	12	\N	2026-11-03 23:02:02.219518+05:30
53	9	\N	2026-11-03 23:02:02.219518+05:30
53	1551	\N	2026-11-03 23:02:02.219518+05:30
53	1552	\N	2026-11-03 23:02:02.219518+05:30
53	1553	\N	2026-11-03 23:02:02.219518+05:30
54	9	\N	2026-11-03 23:02:02.219518+05:30
54	211	\N	2026-11-03 23:02:02.219518+05:30
54	212	\N	2026-11-03 23:02:02.219518+05:30
55	32	\N	2026-11-03 23:02:02.219518+05:30
55	1558	\N	2026-11-03 23:02:02.219518+05:30
56	9	\N	2026-11-03 23:02:02.219518+05:30
56	219	\N	2026-11-03 23:02:02.219518+05:30
57	9	\N	2026-11-03 23:02:02.219518+05:30
57	12	\N	2026-11-03 23:02:02.219518+05:30
58	32	\N	2026-11-03 23:02:02.219518+05:30
58	12	\N	2026-11-03 23:02:02.219518+05:30
59	9	\N	2026-11-03 23:02:02.219518+05:30
59	12	\N	2026-11-03 23:02:02.219518+05:30
60	9	\N	2026-11-03 23:02:02.219518+05:30
60	1568	\N	2026-11-03 23:02:02.219518+05:30
61	19	\N	2026-11-03 23:02:02.219518+05:30
61	12	\N	2026-11-03 23:02:02.219518+05:30
61	239	\N	2026-11-03 23:02:02.219518+05:30
62	26	\N	2026-11-03 23:02:02.219518+05:30
62	12	\N	2026-11-03 23:02:02.219518+05:30
63	32	\N	2026-11-03 23:02:02.219518+05:30
63	1575	\N	2026-11-03 23:02:02.219518+05:30
64	32	\N	2026-11-03 23:02:02.219518+05:30
64	12	\N	2026-11-03 23:02:02.219518+05:30
65	9	\N	2026-11-03 23:02:02.219518+05:30
65	12	\N	2026-11-03 23:02:02.219518+05:30
65	254	\N	2026-11-03 23:02:02.219518+05:30
66	9	\N	2026-11-03 23:02:02.219518+05:30
66	1582	\N	2026-11-03 23:02:02.219518+05:30
67	26	\N	2026-11-03 23:02:02.219518+05:30
67	261	\N	2026-11-03 23:02:02.219518+05:30
68	9	\N	2026-11-03 23:02:02.219518+05:30
68	1586	\N	2026-11-03 23:02:02.219518+05:30
68	1587	\N	2026-11-03 23:02:02.219518+05:30
69	19	\N	2026-11-03 23:02:02.219518+05:30
69	1589	\N	2026-11-03 23:02:02.219518+05:30
70	9	\N	2026-11-03 23:02:02.219518+05:30
70	271	\N	2026-11-03 23:02:02.219518+05:30
70	1592	\N	2026-11-03 23:02:02.219518+05:30
71	9	\N	2026-11-03 23:02:02.219518+05:30
71	275	\N	2026-11-03 23:02:02.219518+05:30
71	276	\N	2026-11-03 23:02:02.219518+05:30
71	1596	\N	2026-11-03 23:02:02.219518+05:30
72	9	\N	2026-11-03 23:02:02.219518+05:30
72	280	\N	2026-11-03 23:02:02.219518+05:30
73	32	\N	2026-11-03 23:02:02.219518+05:30
73	12	\N	2026-11-03 23:02:02.219518+05:30
73	1601	\N	2026-11-03 23:02:02.219518+05:30
74	32	\N	2026-11-03 23:02:02.219518+05:30
74	12	\N	2026-11-03 23:02:02.219518+05:30
75	19	\N	2026-11-03 23:02:02.219518+05:30
75	12	\N	2026-11-03 23:02:02.219518+05:30
76	19	\N	2026-11-03 23:02:02.219518+05:30
76	1607	\N	2026-11-03 23:02:02.219518+05:30
77	19	\N	2026-11-03 23:02:02.219518+05:30
77	1609	\N	2026-11-03 23:02:02.219518+05:30
78	32	\N	2026-11-03 23:02:02.219518+05:30
78	12	\N	2026-11-03 23:02:02.219518+05:30
78	299	\N	2026-11-03 23:02:02.219518+05:30
79	32	\N	2026-11-03 23:02:02.219518+05:30
79	1614	\N	2026-11-03 23:02:02.219518+05:30
79	1615	\N	2026-11-03 23:02:02.219518+05:30
80	19	\N	2026-11-03 23:02:02.219518+05:30
80	12	\N	2026-11-03 23:02:02.219518+05:30
80	307	\N	2026-11-03 23:02:02.219518+05:30
81	9	\N	2026-11-03 23:02:02.219518+05:30
81	1620	\N	2026-11-03 23:02:02.219518+05:30
81	1621	\N	2026-11-03 23:02:02.219518+05:30
82	19	\N	2026-11-03 23:02:02.219518+05:30
82	1623	\N	2026-11-03 23:02:02.219518+05:30
83	26	\N	2026-11-03 23:02:02.219518+05:30
83	12	\N	2026-11-03 23:02:02.219518+05:30
84	19	\N	2026-11-03 23:02:02.219518+05:30
84	1627	\N	2026-11-03 23:02:02.219518+05:30
85	32	\N	2026-11-03 23:02:02.219518+05:30
85	1629	\N	2026-11-03 23:02:02.219518+05:30
86	32	\N	2026-11-03 23:02:02.219518+05:30
86	1631	\N	2026-11-03 23:02:02.219518+05:30
87	9	\N	2026-11-03 23:02:02.219518+05:30
87	12	\N	2026-11-03 23:02:02.219518+05:30
88	26	\N	2026-11-03 23:02:02.219518+05:30
88	12	\N	2026-11-03 23:02:02.219518+05:30
88	1636	\N	2026-11-03 23:02:02.219518+05:30
89	26	\N	2026-11-03 23:02:02.219518+05:30
89	337	\N	2026-11-03 23:02:02.219518+05:30
89	338	\N	2026-11-03 23:02:02.219518+05:30
90	9	\N	2026-11-03 23:02:02.219518+05:30
90	1641	\N	2026-11-03 23:02:02.219518+05:30
91	9	\N	2026-11-03 23:02:02.219518+05:30
91	1643	\N	2026-11-03 23:02:02.219518+05:30
91	1644	\N	2026-11-03 23:02:02.219518+05:30
92	9	\N	2026-11-03 23:02:02.219518+05:30
92	351	\N	2026-11-03 23:02:02.219518+05:30
93	19	\N	2026-11-03 23:02:02.219518+05:30
93	1648	\N	2026-11-03 23:02:02.219518+05:30
94	19	\N	2026-11-03 23:02:02.219518+05:30
94	12	\N	2026-11-03 23:02:02.219518+05:30
95	32	\N	2026-11-03 23:02:02.219518+05:30
95	1652	\N	2026-11-03 23:02:02.219518+05:30
96	26	\N	2026-11-03 23:02:02.219518+05:30
96	364	\N	2026-11-03 23:02:02.219518+05:30
96	365	\N	2026-11-03 23:02:02.219518+05:30
97	32	\N	2026-11-03 23:02:02.219518+05:30
97	1657	\N	2026-11-03 23:02:02.219518+05:30
97	1658	\N	2026-11-03 23:02:02.219518+05:30
98	26	\N	2026-11-03 23:02:02.219518+05:30
98	1660	\N	2026-11-03 23:02:02.219518+05:30
99	26	\N	2026-11-03 23:02:02.219518+05:30
99	376	\N	2026-11-03 23:02:02.219518+05:30
100	19	\N	2026-11-03 23:02:02.219518+05:30
100	12	\N	2026-11-03 23:02:02.219518+05:30
100	1665	\N	2026-11-03 23:02:02.219518+05:30
101	9	\N	2026-11-03 23:02:02.219518+05:30
101	383	\N	2026-11-03 23:02:02.219518+05:30
102	26	\N	2026-11-03 23:02:02.219518+05:30
102	12	\N	2026-11-03 23:02:02.219518+05:30
102	1670	\N	2026-11-03 23:02:02.219518+05:30
103	19	\N	2026-11-03 23:02:02.219518+05:30
103	390	\N	2026-11-03 23:02:02.219518+05:30
103	391	\N	2026-11-03 23:02:02.219518+05:30
104	32	\N	2026-11-03 23:02:02.219518+05:30
104	1675	\N	2026-11-03 23:02:02.219518+05:30
105	9	\N	2026-11-03 23:02:02.219518+05:30
105	12	\N	2026-11-03 23:02:02.219518+05:30
105	1678	\N	2026-11-03 23:02:02.219518+05:30
106	26	\N	2026-11-03 23:02:02.219518+05:30
106	1680	\N	2026-11-03 23:02:02.219518+05:30
107	32	\N	2026-11-03 23:02:02.219518+05:30
107	12	\N	2026-11-03 23:02:02.219518+05:30
107	1683	\N	2026-11-03 23:02:02.219518+05:30
108	19	\N	2026-11-03 23:02:02.219518+05:30
108	1685	\N	2026-11-03 23:02:02.219518+05:30
108	1686	\N	2026-11-03 23:02:02.219518+05:30
109	19	\N	2026-11-03 23:02:02.219518+05:30
109	1688	\N	2026-11-03 23:02:02.219518+05:30
110	26	\N	2026-11-03 23:02:02.219518+05:30
110	12	\N	2026-11-03 23:02:02.219518+05:30
111	19	\N	2026-11-03 23:02:02.219518+05:30
111	12	\N	2026-11-03 23:02:02.219518+05:30
112	9	\N	2026-11-03 23:02:02.219518+05:30
112	1694	\N	2026-11-03 23:02:02.219518+05:30
113	9	\N	2026-11-03 23:02:02.219518+05:30
113	12	\N	2026-11-03 23:02:02.219518+05:30
113	1697	\N	2026-11-03 23:02:02.219518+05:30
114	9	\N	2026-11-03 23:02:02.219518+05:30
114	1699	\N	2026-11-03 23:02:02.219518+05:30
114	1700	\N	2026-11-03 23:02:02.219518+05:30
115	9	\N	2026-11-03 23:02:02.219518+05:30
115	12	\N	2026-11-03 23:02:02.219518+05:30
116	9	\N	2026-11-03 23:02:02.219518+05:30
116	1704	\N	2026-11-03 23:02:02.219518+05:30
117	32	\N	2026-11-03 23:02:02.219518+05:30
117	12	\N	2026-11-03 23:02:02.219518+05:30
118	9	\N	2026-11-03 23:02:02.219518+05:30
118	1708	\N	2026-11-03 23:02:02.219518+05:30
118	448	\N	2026-11-03 23:02:02.219518+05:30
118	1710	\N	2026-11-03 23:02:02.219518+05:30
119	32	\N	2026-11-03 23:02:02.219518+05:30
119	1712	\N	2026-11-03 23:02:02.219518+05:30
119	1713	\N	2026-11-03 23:02:02.219518+05:30
120	32	\N	2026-11-03 23:02:02.219518+05:30
120	12	\N	2026-11-03 23:02:02.219518+05:30
120	456	\N	2026-11-03 23:02:02.219518+05:30
121	9	\N	2026-11-03 23:02:02.219518+05:30
121	1718	\N	2026-11-03 23:02:02.219518+05:30
122	9	\N	2026-11-03 23:02:02.219518+05:30
122	12	\N	2026-11-03 23:02:02.219518+05:30
123	26	\N	2026-11-03 23:02:02.219518+05:30
123	1722	\N	2026-11-03 23:02:02.219518+05:30
124	19	\N	2026-11-03 23:02:02.219518+05:30
124	1724	\N	2026-11-03 23:02:02.219518+05:30
124	1725	\N	2026-11-03 23:02:02.219518+05:30
125	9	\N	2026-11-03 23:02:02.219518+05:30
125	12	\N	2026-11-03 23:02:02.219518+05:30
126	9	\N	2026-11-03 23:02:02.219518+05:30
126	1729	\N	2026-11-03 23:02:02.219518+05:30
126	1730	\N	2026-11-03 23:02:02.219518+05:30
127	19	\N	2026-11-03 23:02:02.219518+05:30
127	1732	\N	2026-11-03 23:02:02.219518+05:30
127	1733	\N	2026-11-03 23:02:02.219518+05:30
128	9	\N	2026-11-03 23:02:02.219518+05:30
128	1735	\N	2026-11-03 23:02:02.219518+05:30
129	32	\N	2026-11-03 23:02:02.219518+05:30
129	1737	\N	2026-11-03 23:02:02.219518+05:30
130	32	\N	2026-11-03 23:02:02.219518+05:30
130	12	\N	2026-11-03 23:02:02.219518+05:30
130	1740	\N	2026-11-03 23:02:02.219518+05:30
131	19	\N	2026-11-03 23:02:02.219518+05:30
131	494	\N	2026-11-03 23:02:02.219518+05:30
131	1743	\N	2026-11-03 23:02:02.219518+05:30
132	26	\N	2026-11-03 23:02:02.219518+05:30
132	1745	\N	2026-11-03 23:02:02.219518+05:30
132	1746	\N	2026-11-03 23:02:02.219518+05:30
133	32	\N	2026-11-03 23:02:02.219518+05:30
133	1748	\N	2026-11-03 23:02:02.219518+05:30
133	1749	\N	2026-11-03 23:02:02.219518+05:30
134	9	\N	2026-11-03 23:02:02.219518+05:30
134	12	\N	2026-11-03 23:02:02.219518+05:30
134	506	\N	2026-11-03 23:02:02.219518+05:30
134	1753	\N	2026-11-03 23:02:02.219518+05:30
135	9	\N	2026-11-03 23:02:02.219518+05:30
135	1755	\N	2026-11-03 23:02:02.219518+05:30
136	32	\N	2026-11-03 23:02:02.219518+05:30
136	514	\N	2026-11-03 23:02:02.219518+05:30
136	515	\N	2026-11-03 23:02:02.219518+05:30
137	19	\N	2026-11-03 23:02:02.219518+05:30
137	1760	\N	2026-11-03 23:02:02.219518+05:30
138	32	\N	2026-11-03 23:02:02.219518+05:30
138	12	\N	2026-11-03 23:02:02.219518+05:30
138	1763	\N	2026-11-03 23:02:02.219518+05:30
139	26	\N	2026-11-03 23:02:02.219518+05:30
139	1765	\N	2026-11-03 23:02:02.219518+05:30
140	32	\N	2026-11-03 23:02:02.219518+05:30
140	12	\N	2026-11-03 23:02:02.219518+05:30
141	26	\N	2026-11-03 23:02:02.219518+05:30
141	1769	\N	2026-11-03 23:02:02.219518+05:30
141	1770	\N	2026-11-03 23:02:02.219518+05:30
142	9	\N	2026-11-03 23:02:02.219518+05:30
142	12	\N	2026-11-03 23:02:02.219518+05:30
143	9	\N	2026-11-03 23:02:02.219518+05:30
143	540	\N	2026-11-03 23:02:02.219518+05:30
144	32	\N	2026-11-03 23:02:02.219518+05:30
144	12	\N	2026-11-03 23:02:02.219518+05:30
144	1777	\N	2026-11-03 23:02:02.219518+05:30
145	9	\N	2026-11-03 23:02:02.219518+05:30
145	12	\N	2026-11-03 23:02:02.219518+05:30
146	32	\N	2026-11-03 23:02:02.219518+05:30
146	1781	\N	2026-11-03 23:02:02.219518+05:30
147	26	\N	2026-11-03 23:02:02.219518+05:30
147	1783	\N	2026-11-03 23:02:02.219518+05:30
148	9	\N	2026-11-03 23:02:02.219518+05:30
148	1785	\N	2026-11-03 23:02:02.219518+05:30
149	9	\N	2026-11-03 23:02:02.219518+05:30
149	562	\N	2026-11-03 23:02:02.219518+05:30
149	563	\N	2026-11-03 23:02:02.219518+05:30
150	9	\N	2026-11-03 23:02:02.219518+05:30
150	12	\N	2026-11-03 23:02:02.219518+05:30
150	1791	\N	2026-11-03 23:02:02.219518+05:30
151	19	\N	2026-11-03 23:02:02.219518+05:30
151	1793	\N	2026-11-03 23:02:02.219518+05:30
151	1794	\N	2026-11-03 23:02:02.219518+05:30
151	1795	\N	2026-11-03 23:02:02.219518+05:30
152	32	\N	2026-11-03 23:02:02.219518+05:30
152	1797	\N	2026-11-03 23:02:02.219518+05:30
153	9	\N	2026-11-03 23:02:02.219518+05:30
153	1799	\N	2026-11-03 23:02:02.219518+05:30
153	1800	\N	2026-11-03 23:02:02.219518+05:30
154	26	\N	2026-11-03 23:02:02.219518+05:30
154	583	\N	2026-11-03 23:02:02.219518+05:30
155	26	\N	2026-11-03 23:02:02.219518+05:30
155	12	\N	2026-11-03 23:02:02.219518+05:30
156	19	\N	2026-11-03 23:02:02.219518+05:30
156	12	\N	2026-11-03 23:02:02.219518+05:30
156	1807	\N	2026-11-03 23:02:02.219518+05:30
157	32	\N	2026-11-03 23:02:02.219518+05:30
157	12	\N	2026-11-03 23:02:02.219518+05:30
158	9	\N	2026-11-03 23:02:02.219518+05:30
158	594	\N	2026-11-03 23:02:02.219518+05:30
159	9	\N	2026-11-03 23:02:02.219518+05:30
159	1813	\N	2026-11-03 23:02:02.219518+05:30
160	9	\N	2026-11-03 23:02:02.219518+05:30
160	600	\N	2026-11-03 23:02:02.219518+05:30
161	19	\N	2026-11-03 23:02:02.219518+05:30
161	12	\N	2026-11-03 23:02:02.219518+05:30
161	1818	\N	2026-11-03 23:02:02.219518+05:30
162	9	\N	2026-11-03 23:02:02.219518+05:30
162	12	\N	2026-11-03 23:02:02.219518+05:30
163	19	\N	2026-11-03 23:02:02.219518+05:30
163	1822	\N	2026-11-03 23:02:02.219518+05:30
163	1823	\N	2026-11-03 23:02:02.219518+05:30
164	26	\N	2026-11-03 23:02:02.219518+05:30
164	614	\N	2026-11-03 23:02:02.219518+05:30
164	615	\N	2026-11-03 23:02:02.219518+05:30
165	32	\N	2026-11-03 23:02:02.219518+05:30
165	619	\N	2026-11-03 23:02:02.219518+05:30
165	1829	\N	2026-11-03 23:02:02.219518+05:30
166	9	\N	2026-11-03 23:02:02.219518+05:30
166	1831	\N	2026-11-03 23:02:02.219518+05:30
167	26	\N	2026-11-03 23:02:02.219518+05:30
167	12	\N	2026-11-03 23:02:02.219518+05:30
167	1834	\N	2026-11-03 23:02:02.219518+05:30
168	26	\N	2026-11-03 23:02:02.219518+05:30
168	1836	\N	2026-11-03 23:02:02.219518+05:30
168	1837	\N	2026-11-03 23:02:02.219518+05:30
169	32	\N	2026-11-03 23:02:02.219518+05:30
169	12	\N	2026-11-03 23:02:02.219518+05:30
169	634	\N	2026-11-03 23:02:02.219518+05:30
170	9	\N	2026-11-03 23:02:02.219518+05:30
170	12	\N	2026-11-03 23:02:02.219518+05:30
171	19	\N	2026-11-03 23:02:02.219518+05:30
171	641	\N	2026-11-03 23:02:02.219518+05:30
171	642	\N	2026-11-03 23:02:02.219518+05:30
172	19	\N	2026-11-03 23:02:02.219518+05:30
172	1847	\N	2026-11-03 23:02:02.219518+05:30
172	1848	\N	2026-11-03 23:02:02.219518+05:30
173	9	\N	2026-11-03 23:02:02.219518+05:30
173	1850	\N	2026-11-03 23:02:02.219518+05:30
174	26	\N	2026-11-03 23:02:02.219518+05:30
174	12	\N	2026-11-03 23:02:02.219518+05:30
174	1853	\N	2026-11-03 23:02:02.219518+05:30
175	9	\N	2026-11-03 23:02:02.219518+05:30
175	1855	\N	2026-11-03 23:02:02.219518+05:30
175	1856	\N	2026-11-03 23:02:02.219518+05:30
176	19	\N	2026-11-03 23:02:02.219518+05:30
176	12	\N	2026-11-03 23:02:02.219518+05:30
177	9	\N	2026-11-03 23:02:02.219518+05:30
177	12	\N	2026-11-03 23:02:02.219518+05:30
177	665	\N	2026-11-03 23:02:02.219518+05:30
178	9	\N	2026-11-03 23:02:02.219518+05:30
178	669	\N	2026-11-03 23:02:02.219518+05:30
179	9	\N	2026-11-03 23:02:02.219518+05:30
179	12	\N	2026-11-03 23:02:02.219518+05:30
180	9	\N	2026-11-03 23:02:02.219518+05:30
180	12	\N	2026-11-03 23:02:02.219518+05:30
180	1868	\N	2026-11-03 23:02:02.219518+05:30
181	32	\N	2026-11-03 23:02:02.219518+05:30
181	1870	\N	2026-11-03 23:02:02.219518+05:30
182	19	\N	2026-11-03 23:02:02.219518+05:30
182	12	\N	2026-11-03 23:02:02.219518+05:30
183	32	\N	2026-11-03 23:02:02.219518+05:30
183	1874	\N	2026-11-03 23:02:02.219518+05:30
184	9	\N	2026-11-03 23:02:02.219518+05:30
184	1876	\N	2026-11-03 23:02:02.219518+05:30
184	1877	\N	2026-11-03 23:02:02.219518+05:30
185	9	\N	2026-11-03 23:02:02.219518+05:30
185	12	\N	2026-11-03 23:02:02.219518+05:30
186	19	\N	2026-11-03 23:02:02.219518+05:30
186	1881	\N	2026-11-03 23:02:02.219518+05:30
186	1882	\N	2026-11-03 23:02:02.219518+05:30
187	19	\N	2026-11-03 23:02:02.219518+05:30
187	1884	\N	2026-11-03 23:02:02.219518+05:30
188	32	\N	2026-11-03 23:02:02.219518+05:30
188	12	\N	2026-11-03 23:02:02.219518+05:30
189	26	\N	2026-11-03 23:02:02.219518+05:30
189	12	\N	2026-11-03 23:02:02.219518+05:30
189	1889	\N	2026-11-03 23:02:02.219518+05:30
189	1890	\N	2026-11-03 23:02:02.219518+05:30
190	9	\N	2026-11-03 23:02:02.219518+05:30
190	1892	\N	2026-11-03 23:02:02.219518+05:30
190	1893	\N	2026-11-03 23:02:02.219518+05:30
191	19	\N	2026-11-03 23:02:02.219518+05:30
191	12	\N	2026-11-03 23:02:02.219518+05:30
191	1896	\N	2026-11-03 23:02:02.219518+05:30
192	32	\N	2026-11-03 23:02:02.219518+05:30
192	1898	\N	2026-11-03 23:02:02.219518+05:30
193	19	\N	2026-11-03 23:02:02.219518+05:30
193	1900	\N	2026-11-03 23:02:02.219518+05:30
194	19	\N	2026-11-03 23:02:02.219518+05:30
194	12	\N	2026-11-03 23:02:02.219518+05:30
195	19	\N	2026-11-03 23:02:02.219518+05:30
195	1904	\N	2026-11-03 23:02:02.219518+05:30
195	1905	\N	2026-11-03 23:02:02.219518+05:30
196	26	\N	2026-11-03 23:02:02.219518+05:30
196	12	\N	2026-11-03 23:02:02.219518+05:30
196	1908	\N	2026-11-03 23:02:02.219518+05:30
197	9	\N	2026-11-03 23:02:02.219518+05:30
197	12	\N	2026-11-03 23:02:02.219518+05:30
197	1911	\N	2026-11-03 23:02:02.219518+05:30
198	9	\N	2026-11-03 23:02:02.219518+05:30
198	12	\N	2026-11-03 23:02:02.219518+05:30
199	9	\N	2026-11-03 23:02:02.219518+05:30
199	12	\N	2026-11-03 23:02:02.219518+05:30
200	9	\N	2026-11-03 23:02:02.219518+05:30
200	1917	\N	2026-11-03 23:02:02.219518+05:30
200	1918	\N	2026-11-03 23:02:02.219518+05:30
201	32	\N	2026-11-03 23:02:02.219518+05:30
201	1920	\N	2026-11-03 23:02:02.219518+05:30
201	1921	\N	2026-11-03 23:02:02.219518+05:30
202	26	\N	2026-11-03 23:02:02.219518+05:30
202	1923	\N	2026-11-03 23:02:02.219518+05:30
203	19	\N	2026-11-03 23:02:02.219518+05:30
203	12	\N	2026-11-03 23:02:02.219518+05:30
203	1926	\N	2026-11-03 23:02:02.219518+05:30
204	26	\N	2026-11-03 23:02:02.219518+05:30
204	12	\N	2026-11-03 23:02:02.219518+05:30
204	1929	\N	2026-11-03 23:02:02.219518+05:30
205	32	\N	2026-11-03 23:02:02.219518+05:30
205	1931	\N	2026-11-03 23:02:02.219518+05:30
206	32	\N	2026-11-03 23:02:02.219518+05:30
206	1933	\N	2026-11-03 23:02:02.219518+05:30
206	1934	\N	2026-11-03 23:02:02.219518+05:30
206	1935	\N	2026-11-03 23:02:02.219518+05:30
207	32	\N	2026-11-03 23:02:02.219518+05:30
207	12	\N	2026-11-03 23:02:02.219518+05:30
208	19	\N	2026-11-03 23:02:02.219518+05:30
208	1939	\N	2026-11-03 23:02:02.219518+05:30
209	32	\N	2026-11-03 23:02:02.219518+05:30
209	1941	\N	2026-11-03 23:02:02.219518+05:30
210	26	\N	2026-11-03 23:02:02.219518+05:30
210	1943	\N	2026-11-03 23:02:02.219518+05:30
211	26	\N	2026-11-03 23:02:02.219518+05:30
211	12	\N	2026-11-03 23:02:02.219518+05:30
212	9	\N	2026-11-03 23:02:02.219518+05:30
212	12	\N	2026-11-03 23:02:02.219518+05:30
212	1948	\N	2026-11-03 23:02:02.219518+05:30
213	9	\N	2026-11-03 23:02:02.219518+05:30
213	12	\N	2026-11-03 23:02:02.219518+05:30
214	19	\N	2026-11-03 23:02:02.219518+05:30
214	1952	\N	2026-11-03 23:02:02.219518+05:30
215	26	\N	2026-11-03 23:02:02.219518+05:30
215	12	\N	2026-11-03 23:02:02.219518+05:30
215	1955	\N	2026-11-03 23:02:02.219518+05:30
216	19	\N	2026-11-03 23:02:02.219518+05:30
216	12	\N	2026-11-03 23:02:02.219518+05:30
217	9	\N	2026-11-03 23:02:02.219518+05:30
217	12	\N	2026-11-03 23:02:02.219518+05:30
217	1960	\N	2026-11-03 23:02:02.219518+05:30
218	19	\N	2026-11-03 23:02:02.219518+05:30
218	1962	\N	2026-11-03 23:02:02.219518+05:30
219	9	\N	2026-11-03 23:02:02.219518+05:30
219	1964	\N	2026-11-03 23:02:02.219518+05:30
220	9	\N	2026-11-03 23:02:02.219518+05:30
220	1966	\N	2026-11-03 23:02:02.219518+05:30
221	9	\N	2026-11-03 23:02:02.219518+05:30
221	1968	\N	2026-11-03 23:02:02.219518+05:30
221	1969	\N	2026-11-03 23:02:02.219518+05:30
222	19	\N	2026-11-03 23:02:02.219518+05:30
222	12	\N	2026-11-03 23:02:02.219518+05:30
223	26	\N	2026-11-03 23:02:02.219518+05:30
223	1973	\N	2026-11-03 23:02:02.219518+05:30
224	19	\N	2026-11-03 23:02:02.219518+05:30
224	1975	\N	2026-11-03 23:02:02.219518+05:30
225	9	\N	2026-11-03 23:02:02.219518+05:30
225	12	\N	2026-11-03 23:02:02.219518+05:30
226	32	\N	2026-11-03 23:02:02.219518+05:30
226	12	\N	2026-11-03 23:02:02.219518+05:30
226	1980	\N	2026-11-03 23:02:02.219518+05:30
227	9	\N	2026-11-03 23:02:02.219518+05:30
227	1982	\N	2026-11-03 23:02:02.219518+05:30
228	32	\N	2026-11-03 23:02:02.219518+05:30
228	1984	\N	2026-11-03 23:02:02.219518+05:30
229	32	\N	2026-11-03 23:02:02.219518+05:30
229	12	\N	2026-11-03 23:02:02.219518+05:30
230	9	\N	2026-11-03 23:02:02.219518+05:30
230	1988	\N	2026-11-03 23:02:02.219518+05:30
231	19	\N	2026-11-03 23:02:02.219518+05:30
231	12	\N	2026-11-03 23:02:02.219518+05:30
232	19	\N	2026-11-03 23:02:02.219518+05:30
232	1992	\N	2026-11-03 23:02:02.219518+05:30
233	9	\N	2026-11-03 23:02:02.219518+05:30
233	1994	\N	2026-11-03 23:02:02.219518+05:30
234	9	\N	2026-11-03 23:02:02.219518+05:30
234	12	\N	2026-11-03 23:02:02.219518+05:30
235	26	\N	2026-11-03 23:02:02.219518+05:30
235	1998	\N	2026-11-03 23:02:02.219518+05:30
236	19	\N	2026-11-03 23:02:02.219518+05:30
236	2000	\N	2026-11-03 23:02:02.219518+05:30
237	26	\N	2026-11-03 23:02:02.219518+05:30
237	12	\N	2026-11-03 23:02:02.219518+05:30
238	19	\N	2026-11-03 23:02:02.219518+05:30
238	2004	\N	2026-11-03 23:02:02.219518+05:30
239	9	\N	2026-11-03 23:02:02.219518+05:30
239	2006	\N	2026-11-03 23:02:02.219518+05:30
240	9	\N	2026-11-03 23:02:02.219518+05:30
240	2008	\N	2026-11-03 23:02:02.219518+05:30
240	2009	\N	2026-11-03 23:02:02.219518+05:30
241	9	\N	2026-11-03 23:02:02.219518+05:30
241	12	\N	2026-11-03 23:02:02.219518+05:30
241	2012	\N	2026-11-03 23:02:02.219518+05:30
242	9	\N	2026-11-03 23:02:02.219518+05:30
242	12	\N	2026-11-03 23:02:02.219518+05:30
243	32	\N	2026-11-03 23:02:02.219518+05:30
243	2016	\N	2026-11-03 23:02:02.219518+05:30
243	2017	\N	2026-11-03 23:02:02.219518+05:30
244	19	\N	2026-11-03 23:02:02.219518+05:30
244	2019	\N	2026-11-03 23:02:02.219518+05:30
244	2020	\N	2026-11-03 23:02:02.219518+05:30
245	19	\N	2026-11-03 23:02:02.219518+05:30
245	2022	\N	2026-11-03 23:02:02.219518+05:30
245	2023	\N	2026-11-03 23:02:02.219518+05:30
246	19	\N	2026-11-03 23:02:02.219518+05:30
246	12	\N	2026-11-03 23:02:02.219518+05:30
246	2026	\N	2026-11-03 23:02:02.219518+05:30
246	2027	\N	2026-11-03 23:02:02.219518+05:30
247	9	\N	2026-11-03 23:02:02.219518+05:30
247	2029	\N	2026-11-03 23:02:02.219518+05:30
248	19	\N	2026-11-03 23:02:02.219518+05:30
248	2031	\N	2026-11-03 23:02:02.219518+05:30
249	26	\N	2026-11-03 23:02:02.219518+05:30
249	2033	\N	2026-11-03 23:02:02.219518+05:30
249	2034	\N	2026-11-03 23:02:02.219518+05:30
250	19	\N	2026-11-03 23:02:02.219518+05:30
250	2036	\N	2026-11-03 23:02:02.219518+05:30
250	2037	\N	2026-11-03 23:02:02.219518+05:30
251	32	\N	2026-11-03 23:02:02.219518+05:30
251	2039	\N	2026-11-03 23:02:02.219518+05:30
251	2040	\N	2026-11-03 23:02:02.219518+05:30
251	2041	\N	2026-11-03 23:02:02.219518+05:30
251	2042	\N	2026-11-03 23:02:02.219518+05:30
252	9	\N	2026-11-03 23:02:02.219518+05:30
252	2044	\N	2026-11-03 23:02:02.219518+05:30
253	19	\N	2026-11-03 23:02:02.219518+05:30
253	2046	\N	2026-11-03 23:02:02.219518+05:30
254	9	\N	2026-11-03 23:02:02.219518+05:30
254	2048	\N	2026-11-03 23:02:02.219518+05:30
254	2049	\N	2026-11-03 23:02:02.219518+05:30
255	32	\N	2026-11-03 23:02:02.219518+05:30
255	2051	\N	2026-11-03 23:02:02.219518+05:30
256	19	\N	2026-11-03 23:02:02.219518+05:30
256	12	\N	2026-11-03 23:02:02.219518+05:30
256	2054	\N	2026-11-03 23:02:02.219518+05:30
256	2055	\N	2026-11-03 23:02:02.219518+05:30
257	26	\N	2026-11-03 23:02:02.219518+05:30
257	12	\N	2026-11-03 23:02:02.219518+05:30
257	2058	\N	2026-11-03 23:02:02.219518+05:30
258	32	\N	2026-11-03 23:02:02.219518+05:30
258	12	\N	2026-11-03 23:02:02.219518+05:30
259	26	\N	2026-11-03 23:02:02.219518+05:30
259	2062	\N	2026-11-03 23:02:02.219518+05:30
259	2063	\N	2026-11-03 23:02:02.219518+05:30
260	32	\N	2026-11-03 23:02:02.219518+05:30
260	12	\N	2026-11-03 23:02:02.219518+05:30
261	9	\N	2026-11-03 23:02:02.219518+05:30
261	2067	\N	2026-11-03 23:02:02.219518+05:30
262	26	\N	2026-11-03 23:02:02.219518+05:30
262	12	\N	2026-11-03 23:02:02.219518+05:30
262	2070	\N	2026-11-03 23:02:02.219518+05:30
263	26	\N	2026-11-03 23:02:02.219518+05:30
263	2072	\N	2026-11-03 23:02:02.219518+05:30
263	2073	\N	2026-11-03 23:02:02.219518+05:30
264	9	\N	2026-11-03 23:02:02.219518+05:30
264	2075	\N	2026-11-03 23:02:02.219518+05:30
264	2076	\N	2026-11-03 23:02:02.219518+05:30
265	26	\N	2026-11-03 23:02:02.219518+05:30
265	2078	\N	2026-11-03 23:02:02.219518+05:30
265	2079	\N	2026-11-03 23:02:02.219518+05:30
266	32	\N	2026-11-03 23:02:02.219518+05:30
266	12	\N	2026-11-03 23:02:02.219518+05:30
266	2082	\N	2026-11-03 23:02:02.219518+05:30
267	32	\N	2026-11-03 23:02:02.219518+05:30
267	2084	\N	2026-11-03 23:02:02.219518+05:30
268	9	\N	2026-11-03 23:02:02.219518+05:30
268	2086	\N	2026-11-03 23:02:02.219518+05:30
268	2087	\N	2026-11-03 23:02:02.219518+05:30
269	9	\N	2026-11-03 23:02:02.219518+05:30
269	2089	\N	2026-11-03 23:02:02.219518+05:30
269	2090	\N	2026-11-03 23:02:02.219518+05:30
270	32	\N	2026-11-03 23:02:02.219518+05:30
270	12	\N	2026-11-03 23:02:02.219518+05:30
271	19	\N	2026-11-03 23:02:02.219518+05:30
271	12	\N	2026-11-03 23:02:02.219518+05:30
271	2095	\N	2026-11-03 23:02:02.219518+05:30
272	19	\N	2026-11-03 23:02:02.219518+05:30
272	2097	\N	2026-11-03 23:02:02.219518+05:30
273	9	\N	2026-11-03 23:02:02.219518+05:30
273	2099	\N	2026-11-03 23:02:02.219518+05:30
274	19	\N	2026-11-03 23:02:02.219518+05:30
274	12	\N	2026-11-03 23:02:02.219518+05:30
275	9	\N	2026-11-03 23:02:02.219518+05:30
275	2103	\N	2026-11-03 23:02:02.219518+05:30
276	9	\N	2026-11-03 23:02:02.219518+05:30
276	12	\N	2026-11-03 23:02:02.219518+05:30
277	26	\N	2026-11-03 23:02:02.219518+05:30
277	12	\N	2026-11-03 23:02:02.219518+05:30
278	19	\N	2026-11-03 23:02:02.219518+05:30
278	2109	\N	2026-11-03 23:02:02.219518+05:30
278	2110	\N	2026-11-03 23:02:02.219518+05:30
279	19	\N	2026-11-03 23:02:02.219518+05:30
279	2112	\N	2026-11-03 23:02:02.219518+05:30
280	9	\N	2026-11-03 23:02:02.219518+05:30
280	12	\N	2026-11-03 23:02:02.219518+05:30
281	9	\N	2026-11-03 23:02:02.219518+05:30
281	2116	\N	2026-11-03 23:02:02.219518+05:30
282	26	\N	2026-11-03 23:02:02.219518+05:30
282	2118	\N	2026-11-03 23:02:02.219518+05:30
282	2119	\N	2026-11-03 23:02:02.219518+05:30
283	9	\N	2026-11-03 23:02:02.219518+05:30
283	2121	\N	2026-11-03 23:02:02.219518+05:30
284	9	\N	2026-11-03 23:02:02.219518+05:30
284	12	\N	2026-11-03 23:02:02.219518+05:30
285	32	\N	2026-11-03 23:02:02.219518+05:30
285	12	\N	2026-11-03 23:02:02.219518+05:30
286	32	\N	2026-11-03 23:02:02.219518+05:30
286	12	\N	2026-11-03 23:02:02.219518+05:30
286	2128	\N	2026-11-03 23:02:02.219518+05:30
287	19	\N	2026-11-03 23:02:02.219518+05:30
287	2130	\N	2026-11-03 23:02:02.219518+05:30
288	26	\N	2026-11-03 23:02:02.219518+05:30
288	12	\N	2026-11-03 23:02:02.219518+05:30
288	2133	\N	2026-11-03 23:02:02.219518+05:30
289	32	\N	2026-11-03 23:02:02.219518+05:30
289	12	\N	2026-11-03 23:02:02.219518+05:30
290	9	\N	2026-11-03 23:02:02.219518+05:30
290	2137	\N	2026-11-03 23:02:02.219518+05:30
290	2138	\N	2026-11-03 23:02:02.219518+05:30
291	32	\N	2026-11-03 23:02:02.219518+05:30
291	12	\N	2026-11-03 23:02:02.219518+05:30
291	2141	\N	2026-11-03 23:02:02.219518+05:30
292	26	\N	2026-11-03 23:02:02.219518+05:30
292	2143	\N	2026-11-03 23:02:02.219518+05:30
293	19	\N	2026-11-03 23:02:02.219518+05:30
293	12	\N	2026-11-03 23:02:02.219518+05:30
294	19	\N	2026-11-03 23:02:02.219518+05:30
294	2147	\N	2026-11-03 23:02:02.219518+05:30
295	26	\N	2026-11-03 23:02:02.219518+05:30
295	2149	\N	2026-11-03 23:02:02.219518+05:30
295	2150	\N	2026-11-03 23:02:02.219518+05:30
296	9	\N	2026-11-03 23:02:02.219518+05:30
296	12	\N	2026-11-03 23:02:02.219518+05:30
297	9	\N	2026-11-03 23:02:02.219518+05:30
297	2154	\N	2026-11-03 23:02:02.219518+05:30
298	19	\N	2026-11-03 23:02:02.219518+05:30
298	2156	\N	2026-11-03 23:02:02.219518+05:30
299	19	\N	2026-11-03 23:02:02.219518+05:30
299	12	\N	2026-11-03 23:02:02.219518+05:30
300	32	\N	2026-11-03 23:02:02.219518+05:30
300	2160	\N	2026-11-03 23:02:02.219518+05:30
300	2161	\N	2026-11-03 23:02:02.219518+05:30
301	10	\N	2026-11-03 23:02:02.219518+05:30
301	9	\N	2026-11-03 23:02:02.219518+05:30
302	1394	\N	2026-11-03 23:02:02.219518+05:30
302	9	\N	2026-11-03 23:02:02.219518+05:30
303	1400	\N	2026-11-03 23:02:02.219518+05:30
303	9	\N	2026-11-03 23:02:02.219518+05:30
304	1404	\N	2026-11-03 23:02:02.219518+05:30
304	9	\N	2026-11-03 23:02:02.219518+05:30
\.


--
-- Data for Name: match_evidence; Type: TABLE DATA; Schema: oniontrace; Owner: -
--

COPY oniontrace.match_evidence (run_id, service_id, host_id, fp_id, weight) FROM stdin;
\.


--
-- Data for Name: match_result; Type: TABLE DATA; Schema: oniontrace; Owner: -
--

COPY oniontrace.match_result (run_id, service_id, host_id, score, rank) FROM stdin;
\.


--
-- Data for Name: onion_service; Type: TABLE DATA; Schema: oniontrace; Owner: -
--

COPY oniontrace.onion_service (service_id, onion_address, source, is_lab, first_seen, last_seen) FROM stdin;
6	3g7gyhj5uuflo3za6j5on6vvawuldipfklqvnwgquurcamrd2obfcoqd.onion	lab	t	2026-11-03 18:18:59.897705+05:30	2026-11-03 23:01:14.526922+05:30
8	bgthjmlkeklskwlun5i5ivsf7ovv2aa2jtcxpimqatbse4gkgbm52uid.onion	lab	t	2026-11-03 23:01:16.061489+05:30	2026-11-03 23:01:16.061489+05:30
9	hdwnwcve275r5x4uw7wh2cpspya64oopd2hbqo2rtbnipkc35h5w5kad.onion	lab	t	2026-11-03 23:01:17.355797+05:30	2026-11-03 23:01:17.355797+05:30
10	yc3yvqe6ab72m5ce4szf4fxy7b3bdyeo5vbe6xrxabvyxrneoftxwfyd.onion	lab	t	2026-11-03 23:01:18.712026+05:30	2026-11-03 23:01:18.712026+05:30
11	77y6usrscyudgrkitmiv4uumof3cjj6hrtax5b54ugrroiadw3uaifqd.onion	lab	t	2026-11-03 23:01:20.49328+05:30	2026-11-03 23:01:20.49328+05:30
\.


--
-- Data for Name: service_fingerprint; Type: TABLE DATA; Schema: oniontrace; Owner: -
--

COPY oniontrace.service_fingerprint (service_id, fp_id, request_id, observed_at) FROM stdin;
6	8	3	2026-11-03 18:18:59.897705+05:30
6	9	3	2026-11-03 18:18:59.897705+05:30
6	10	3	2026-11-03 18:18:59.897705+05:30
8	1394	5	2026-11-03 23:01:16.061489+05:30
8	9	5	2026-11-03 23:01:16.061489+05:30
8	1396	5	2026-11-03 23:01:16.061489+05:30
9	1397	6	2026-11-03 23:01:17.355797+05:30
9	9	6	2026-11-03 23:01:17.355797+05:30
9	1399	6	2026-11-03 23:01:17.355797+05:30
9	1400	6	2026-11-03 23:01:17.355797+05:30
10	1401	7	2026-11-03 23:01:18.712026+05:30
10	9	7	2026-11-03 23:01:18.712026+05:30
10	1403	7	2026-11-03 23:01:18.712026+05:30
10	1404	7	2026-11-03 23:01:18.712026+05:30
11	1405	8	2026-11-03 23:01:20.49328+05:30
11	9	8	2026-11-03 23:01:20.49328+05:30
11	1407	8	2026-11-03 23:01:20.49328+05:30
\.


--
-- Data for Name: wallet_cluster_member; Type: TABLE DATA; Schema: oniontrace; Owner: -
--

COPY oniontrace.wallet_cluster_member (cluster_id, fp_id) FROM stdin;
\.


--
-- Name: analysis_run_run_id_seq; Type: SEQUENCE SET; Schema: oniontrace; Owner: -
--

SELECT pg_catalog.setval('oniontrace.analysis_run_run_id_seq', 1, false);


--
-- Name: clearnet_host_host_id_seq; Type: SEQUENCE SET; Schema: oniontrace; Owner: -
--

SELECT pg_catalog.setval('oniontrace.clearnet_host_host_id_seq', 304, true);


--
-- Name: crawl_request_request_id_seq; Type: SEQUENCE SET; Schema: oniontrace; Owner: -
--

SELECT pg_catalog.setval('oniontrace.crawl_request_request_id_seq', 8, true);


--
-- Name: fingerprint_fp_id_seq; Type: SEQUENCE SET; Schema: oniontrace; Owner: -
--

SELECT pg_catalog.setval('oniontrace.fingerprint_fp_id_seq', 2165, true);


--
-- Name: onion_service_service_id_seq; Type: SEQUENCE SET; Schema: oniontrace; Owner: -
--

SELECT pg_catalog.setval('oniontrace.onion_service_service_id_seq', 11, true);


--
-- Name: analysis_run analysis_run_pkey; Type: CONSTRAINT; Schema: oniontrace; Owner: -
--

ALTER TABLE ONLY oniontrace.analysis_run
    ADD CONSTRAINT analysis_run_pkey PRIMARY KEY (run_id);


--
-- Name: btc_tx_input btc_tx_input_pkey; Type: CONSTRAINT; Schema: oniontrace; Owner: -
--

ALTER TABLE ONLY oniontrace.btc_tx_input
    ADD CONSTRAINT btc_tx_input_pkey PRIMARY KEY (txid, fp_id);


--
-- Name: clearnet_host clearnet_host_ip_key; Type: CONSTRAINT; Schema: oniontrace; Owner: -
--

ALTER TABLE ONLY oniontrace.clearnet_host
    ADD CONSTRAINT clearnet_host_ip_key UNIQUE (ip);


--
-- Name: clearnet_host clearnet_host_pkey; Type: CONSTRAINT; Schema: oniontrace; Owner: -
--

ALTER TABLE ONLY oniontrace.clearnet_host
    ADD CONSTRAINT clearnet_host_pkey PRIMARY KEY (host_id);


--
-- Name: crawl_request crawl_request_pkey; Type: CONSTRAINT; Schema: oniontrace; Owner: -
--

ALTER TABLE ONLY oniontrace.crawl_request
    ADD CONSTRAINT crawl_request_pkey PRIMARY KEY (request_id);


--
-- Name: fingerprint fingerprint_pkey; Type: CONSTRAINT; Schema: oniontrace; Owner: -
--

ALTER TABLE ONLY oniontrace.fingerprint
    ADD CONSTRAINT fingerprint_pkey PRIMARY KEY (fp_id);


--
-- Name: fingerprint fingerprint_type_id_value_key; Type: CONSTRAINT; Schema: oniontrace; Owner: -
--

ALTER TABLE ONLY oniontrace.fingerprint
    ADD CONSTRAINT fingerprint_type_id_value_key UNIQUE (type_id, value);


--
-- Name: fingerprint_type fingerprint_type_name_key; Type: CONSTRAINT; Schema: oniontrace; Owner: -
--

ALTER TABLE ONLY oniontrace.fingerprint_type
    ADD CONSTRAINT fingerprint_type_name_key UNIQUE (name);


--
-- Name: fingerprint_type fingerprint_type_pkey; Type: CONSTRAINT; Schema: oniontrace; Owner: -
--

ALTER TABLE ONLY oniontrace.fingerprint_type
    ADD CONSTRAINT fingerprint_type_pkey PRIMARY KEY (type_id);


--
-- Name: ground_truth ground_truth_pkey; Type: CONSTRAINT; Schema: oniontrace; Owner: -
--

ALTER TABLE ONLY oniontrace.ground_truth
    ADD CONSTRAINT ground_truth_pkey PRIMARY KEY (service_id);


--
-- Name: host_fingerprint host_fingerprint_pkey; Type: CONSTRAINT; Schema: oniontrace; Owner: -
--

ALTER TABLE ONLY oniontrace.host_fingerprint
    ADD CONSTRAINT host_fingerprint_pkey PRIMARY KEY (host_id, fp_id);


--
-- Name: match_result match_result_pkey; Type: CONSTRAINT; Schema: oniontrace; Owner: -
--

ALTER TABLE ONLY oniontrace.match_result
    ADD CONSTRAINT match_result_pkey PRIMARY KEY (run_id, service_id, host_id);


--
-- Name: onion_service onion_service_onion_address_key; Type: CONSTRAINT; Schema: oniontrace; Owner: -
--

ALTER TABLE ONLY oniontrace.onion_service
    ADD CONSTRAINT onion_service_onion_address_key UNIQUE (onion_address);


--
-- Name: onion_service onion_service_pkey; Type: CONSTRAINT; Schema: oniontrace; Owner: -
--

ALTER TABLE ONLY oniontrace.onion_service
    ADD CONSTRAINT onion_service_pkey PRIMARY KEY (service_id);


--
-- Name: service_fingerprint service_fingerprint_pkey; Type: CONSTRAINT; Schema: oniontrace; Owner: -
--

ALTER TABLE ONLY oniontrace.service_fingerprint
    ADD CONSTRAINT service_fingerprint_pkey PRIMARY KEY (service_id, fp_id);


--
-- Name: wallet_cluster_member wallet_cluster_member_pkey; Type: CONSTRAINT; Schema: oniontrace; Owner: -
--

ALTER TABLE ONLY oniontrace.wallet_cluster_member
    ADD CONSTRAINT wallet_cluster_member_pkey PRIMARY KEY (cluster_id, fp_id);


--
-- Name: crawl_request_service_idx; Type: INDEX; Schema: oniontrace; Owner: -
--

CREATE INDEX crawl_request_service_idx ON oniontrace.crawl_request USING btree (service_id);


--
-- Name: host_fingerprint_fp_id_idx; Type: INDEX; Schema: oniontrace; Owner: -
--

CREATE INDEX host_fingerprint_fp_id_idx ON oniontrace.host_fingerprint USING btree (fp_id);


--
-- Name: service_fingerprint_fp_idx; Type: INDEX; Schema: oniontrace; Owner: -
--

CREATE INDEX service_fingerprint_fp_idx ON oniontrace.service_fingerprint USING btree (fp_id);


--
-- Name: btc_tx_input btc_tx_input_fp_id_fkey; Type: FK CONSTRAINT; Schema: oniontrace; Owner: -
--

ALTER TABLE ONLY oniontrace.btc_tx_input
    ADD CONSTRAINT btc_tx_input_fp_id_fkey FOREIGN KEY (fp_id) REFERENCES oniontrace.fingerprint(fp_id);


--
-- Name: crawl_request crawl_request_service_id_fkey; Type: FK CONSTRAINT; Schema: oniontrace; Owner: -
--

ALTER TABLE ONLY oniontrace.crawl_request
    ADD CONSTRAINT crawl_request_service_id_fkey FOREIGN KEY (service_id) REFERENCES oniontrace.onion_service(service_id) ON DELETE CASCADE;


--
-- Name: fingerprint fingerprint_type_id_fkey; Type: FK CONSTRAINT; Schema: oniontrace; Owner: -
--

ALTER TABLE ONLY oniontrace.fingerprint
    ADD CONSTRAINT fingerprint_type_id_fkey FOREIGN KEY (type_id) REFERENCES oniontrace.fingerprint_type(type_id);


--
-- Name: ground_truth ground_truth_host_id_fkey; Type: FK CONSTRAINT; Schema: oniontrace; Owner: -
--

ALTER TABLE ONLY oniontrace.ground_truth
    ADD CONSTRAINT ground_truth_host_id_fkey FOREIGN KEY (host_id) REFERENCES oniontrace.clearnet_host(host_id);


--
-- Name: ground_truth ground_truth_service_id_fkey; Type: FK CONSTRAINT; Schema: oniontrace; Owner: -
--

ALTER TABLE ONLY oniontrace.ground_truth
    ADD CONSTRAINT ground_truth_service_id_fkey FOREIGN KEY (service_id) REFERENCES oniontrace.onion_service(service_id);


--
-- Name: host_fingerprint host_fingerprint_fp_id_fkey; Type: FK CONSTRAINT; Schema: oniontrace; Owner: -
--

ALTER TABLE ONLY oniontrace.host_fingerprint
    ADD CONSTRAINT host_fingerprint_fp_id_fkey FOREIGN KEY (fp_id) REFERENCES oniontrace.fingerprint(fp_id);


--
-- Name: host_fingerprint host_fingerprint_host_id_fkey; Type: FK CONSTRAINT; Schema: oniontrace; Owner: -
--

ALTER TABLE ONLY oniontrace.host_fingerprint
    ADD CONSTRAINT host_fingerprint_host_id_fkey FOREIGN KEY (host_id) REFERENCES oniontrace.clearnet_host(host_id) ON DELETE CASCADE;


--
-- Name: match_evidence match_evidence_fp_id_fkey; Type: FK CONSTRAINT; Schema: oniontrace; Owner: -
--

ALTER TABLE ONLY oniontrace.match_evidence
    ADD CONSTRAINT match_evidence_fp_id_fkey FOREIGN KEY (fp_id) REFERENCES oniontrace.fingerprint(fp_id);


--
-- Name: match_evidence match_evidence_run_id_service_id_host_id_fkey; Type: FK CONSTRAINT; Schema: oniontrace; Owner: -
--

ALTER TABLE ONLY oniontrace.match_evidence
    ADD CONSTRAINT match_evidence_run_id_service_id_host_id_fkey FOREIGN KEY (run_id, service_id, host_id) REFERENCES oniontrace.match_result(run_id, service_id, host_id) ON DELETE CASCADE;


--
-- Name: match_result match_result_host_id_fkey; Type: FK CONSTRAINT; Schema: oniontrace; Owner: -
--

ALTER TABLE ONLY oniontrace.match_result
    ADD CONSTRAINT match_result_host_id_fkey FOREIGN KEY (host_id) REFERENCES oniontrace.clearnet_host(host_id);


--
-- Name: match_result match_result_run_id_fkey; Type: FK CONSTRAINT; Schema: oniontrace; Owner: -
--

ALTER TABLE ONLY oniontrace.match_result
    ADD CONSTRAINT match_result_run_id_fkey FOREIGN KEY (run_id) REFERENCES oniontrace.analysis_run(run_id) ON DELETE CASCADE;


--
-- Name: match_result match_result_service_id_fkey; Type: FK CONSTRAINT; Schema: oniontrace; Owner: -
--

ALTER TABLE ONLY oniontrace.match_result
    ADD CONSTRAINT match_result_service_id_fkey FOREIGN KEY (service_id) REFERENCES oniontrace.onion_service(service_id);


--
-- Name: service_fingerprint service_fingerprint_fp_id_fkey; Type: FK CONSTRAINT; Schema: oniontrace; Owner: -
--

ALTER TABLE ONLY oniontrace.service_fingerprint
    ADD CONSTRAINT service_fingerprint_fp_id_fkey FOREIGN KEY (fp_id) REFERENCES oniontrace.fingerprint(fp_id);


--
-- Name: service_fingerprint service_fingerprint_request_id_fkey; Type: FK CONSTRAINT; Schema: oniontrace; Owner: -
--

ALTER TABLE ONLY oniontrace.service_fingerprint
    ADD CONSTRAINT service_fingerprint_request_id_fkey FOREIGN KEY (request_id) REFERENCES oniontrace.crawl_request(request_id);


--
-- Name: service_fingerprint service_fingerprint_service_id_fkey; Type: FK CONSTRAINT; Schema: oniontrace; Owner: -
--

ALTER TABLE ONLY oniontrace.service_fingerprint
    ADD CONSTRAINT service_fingerprint_service_id_fkey FOREIGN KEY (service_id) REFERENCES oniontrace.onion_service(service_id) ON DELETE CASCADE;


--
-- Name: wallet_cluster_member wallet_cluster_member_fp_id_fkey; Type: FK CONSTRAINT; Schema: oniontrace; Owner: -
--

ALTER TABLE ONLY oniontrace.wallet_cluster_member
    ADD CONSTRAINT wallet_cluster_member_fp_id_fkey FOREIGN KEY (fp_id) REFERENCES oniontrace.fingerprint(fp_id);


--
-- PostgreSQL database dump complete
--

\unrestrict QDov77MVf1BgknbHitOi2cGMzMr8FW4dSmLRj08OuE5ZXIF9lzkbgEuy5h2dfU9

