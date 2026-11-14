"""OnionTrace dashboard.

  streamlit run dashboard.py

Needs the same environment variables as the command-line tool (ONION_DB_PASSWORD at least).
It only READS the database; it never changes anything.
"""
import math

import altair as alt
import pandas as pd
import streamlit as st

import oniontrace as ot

st.set_page_config(page_title="OnionTrace", layout="wide")

st.markdown("""
<style>
.block-container {max-width: 1180px; padding-top: 2.2rem;}
#MainMenu, footer, [data-testid="stAppDeployButton"], .stDeployButton {display: none;}
h1, h2, h3 {font-family: "Iowan Old Style", "Palatino Linotype", Georgia, "DejaVu Serif", serif;
            font-weight: 600; letter-spacing: -0.01em; color: #1d2a30;}
h1 {font-size: 2.2rem; border-bottom: 1px solid #d8d1bf; padding-bottom: .45rem; margin-bottom: .3rem;}
[data-testid="stSidebar"] {background: #f0ece2; border-right: 1px solid #ddd6c6;}
[data-testid="stMetric"] {border-top: 2px solid #1f4e5f; padding: .55rem 0 .2rem 0;}
[data-testid="stMetricLabel"] p {font-size: .72rem; text-transform: uppercase;
                                 letter-spacing: .07em; color: #6b675c;}
[data-testid="stMetricValue"] {font-family: Georgia, "DejaVu Serif", serif; font-size: 1.9rem; color: #1d2a30;}
button[data-baseweb="tab"] {font-weight: 500; color: #5a564c;}
button[data-baseweb="tab"][aria-selected="true"] {color: #1f4e5f;}
[data-testid="stAlert"] {border-radius: 2px;}
[data-testid="stDataFrame"] {border: 1px solid #ddd6c6;}
</style>
""", unsafe_allow_html=True)


@st.cache_resource
def connection():
    c = ot.connect()
    c.autocommit = True                      # read-only use; avoids stuck transactions
    return c


@st.cache_data(ttl=600)
def services():
    with connection().cursor() as cur:
        cur.execute("""SELECT s.service_id, s.onion_address, COALESCE(g.leak_type, '?')
                       FROM onion_service s LEFT JOIN ground_truth g USING (service_id)
                       ORDER BY s.service_id""")
        return cur.fetchall()


@st.cache_data(ttl=600)
def haystack_size():
    with connection().cursor() as cur:
        return ot.n_hosts(cur)


@st.cache_data(ttl=600)
def all_rankings():
    with connection().cursor() as cur:
        return ot.rankings(cur)


@st.cache_data(ttl=600)
def candidate_table(service_id, top):
    with connection().cursor() as cur:
        cur.execute("""
            SELECT hf.host_id, COALESCE(h.hostname, h.ip::text), SUM(w.weight) AS score,
                   MIN(w.df) AS rarest,
                   array_agg(f.type_id::text || ':' || round(w.weight::numeric, 2)::text || ':' || w.df::text
                             ORDER BY w.weight DESC) AS evidence
            FROM service_fingerprint sf
            JOIN host_fingerprint hf USING (fp_id)
            JOIN fp_weight w USING (fp_id)
            JOIN fingerprint f USING (fp_id)
            JOIN clearnet_host h ON h.host_id = hf.host_id
            WHERE sf.service_id = %s
            GROUP BY hf.host_id, h.hostname, h.ip HAVING SUM(w.weight) > 0
            ORDER BY score DESC, hf.host_id LIMIT %s""", (service_id, top))
        rows = cur.fetchall()
    ln_n = math.log(haystack_size())
    out = []
    for i, (_, name, score, rarest, ev) in enumerate(rows, 1):
        parts = [f"{ot.TYPE_NAMES.get(int(t), t)} (on {df} hosts)" for t, _, df in (e.split(":") for e in ev)]
        out.append({"Rank": i, "Clearnet host": name,
                    "Confidence %": min(100, round(100 * float(score) / ln_n)),
                    "Score": round(float(score), 2), "Rarest shared clue (hosts)": rarest,
                    "Shared evidence": ", ".join(parts)})
    return pd.DataFrame(out)


@st.cache_data(ttl=600)
def run_evaluate(max_df, exclude=()):
    with connection().cursor() as cur:
        return ot.evaluate(cur, max_df, exclude)


@st.cache_data(ttl=600)
def run_ablation(max_df):
    out = []
    for label, excl in [("all clues", ())] + [(f"without {n}", (t,)) for t, n in ot.TYPE_NAMES.items()]:
        _, m = run_evaluate(max_df, excl)
        out.append({"Clues used": label, "precision@1": round(m["p1"], 2),
                    "recall": round(m["recall"], 2), "false alarms": m["control_fp"]})
    return pd.DataFrame(out)


@st.cache_data(ttl=600)
def run_sweep():
    out = []
    for cap in ot.SWEEP_CAPS:
        _, m = run_evaluate(cap)
        out.append({"max-df": cap, "precision@1": round(m["p1"], 2),
                    "recall": round(m["recall"], 2), "false alarms": m["control_fp"]})
    return pd.DataFrame(out)


def colour_result(v):
    if v == "FOUND" or str(v).startswith("OK"):
        return "background-color: #e3ecdf; color: #2f4a2a"
    if v == "MISSED":
        return "background-color: #f3e8d2; color: #6a4a1c"
    if v == "FALSE ALARM":
        return "background-color: #f0d9d3; color: #7a2a1c"
    return ""


# ---------------------------------------------------------------- header + sidebar
st.title("OnionTrace")
st.caption("Passive correlation of onion-service clues with clearnet hosts. "
           "Lab data only: planted leaks, simulated and public hosts. Not proof of any real person's identity.")

with st.sidebar:
    st.header("Rarity limit")
    max_df = st.select_slider("max-df: a clue is 'rare' if shared by at most this many hosts",
                              options=ot.SWEEP_CAPS, value=20)
    st.write(f"Haystack: **{haystack_size():,}** clearnet hosts")
    st.caption("A result is a confident match only if one host clearly wins "
               "and at least one shared clue is rare. Move the slider and watch the Evaluation tab.")

tab_a, tab_e, tab_s, tab_i = st.tabs(["Analyze a service", "Evaluation", "Ablation & sweep", "About & ethics"])

# ---------------------------------------------------------------- tab 1
with tab_a:
    svc = services()
    labels = {f"{addr if len(addr) < 24 else addr[:14] + '…'}   [{leak}]": (sid, addr, leak) for sid, addr, leak in svc}
    choice = st.selectbox("Onion service (the label in [brackets] is the lab answer key)", list(labels))
    top = st.slider("Candidates to show", 3, 15, 5)
    sid, addr, leak = labels[choice]
    df = candidate_table(sid, top)
    ok, why = ot.verdict(all_rankings().get(sid, []), max_df)
    if df.empty:
        st.info("No shared clues with any clearnet host.")
    else:
        if ok:
            st.success(f"**Confident match → {df.iloc[0]['Clearnet host']}**  ·  {why}")
        else:
            st.warning(f"**No confident match**  ·  {why}")
        st.dataframe(df, width="stretch", hide_index=True,
                     column_config={"Confidence %": st.column_config.ProgressColumn(
                         "Confidence %", min_value=0, max_value=100, format="%d%%")})
        st.bar_chart(df.set_index("Clearnet host")["Score"], color="#1f4e5f")
    st.caption(f"Answer key (lab only): scenario **{leak}**")

# ---------------------------------------------------------------- tab 2
with tab_e:
    rows, m = run_evaluate(max_df)
    st.subheader(f"Results at max-df = {max_df}")
    c = st.columns(6)
    c[0].metric("Leaky services", m["leaky"])
    c[1].metric("Precision@1", f"{m['p1']:.2f}")
    c[2].metric("Precision@3", f"{m['p3']:.2f}")
    c[3].metric("MRR", f"{m['mrr']:.2f}")
    c[4].metric("Recall (confident)", f"{m['recall']:.2f}")
    c[5].metric("Control false alarms", m["control_fp"])
    res = pd.DataFrame(rows, columns=["Service id", "Scenario", "True host", "True host rank",
                                      "Best guess", "Best score", "Result"]).astype(str)
    summary = (res.groupby("Scenario", sort=False)
               .agg(Services=("Result", "size"),
                    Outcome=("Result", lambda s: ", ".join(f"{n} {k}" for k, n in s.value_counts().items())),
                    Ranks=("True host rank", lambda s: "/".join(x for x in s if x != "-")))
               .reset_index())
    st.markdown("**By scenario**")
    st.dataframe(summary, width="stretch", hide_index=True)
    st.markdown("**Every service**")
    st.dataframe(res.style.map(colour_result, subset=["Result"]), width="stretch", hide_index=True)

# ---------------------------------------------------------------- tab 3
with tab_s:
    st.subheader("Ablation: remove one clue type at a time")
    ab = run_ablation(max_df)
    st.dataframe(ab, width="stretch", hide_index=True)
    long = ab.melt(id_vars="Clues used", value_vars=["precision@1", "recall"], var_name="metric", value_name="value")
    st.altair_chart(
        alt.Chart(long).mark_bar().encode(
            x=alt.X("Clues used:N", sort=list(ab["Clues used"]), axis=alt.Axis(labelAngle=-25, title=None)),
            xOffset="metric:N",
            y=alt.Y("value:Q", scale=alt.Scale(domain=[0, 1]), title=None),
            color=alt.Color("metric:N", title=None, scale=alt.Scale(range=["#1f4e5f", "#b5763a"]))),
        width="stretch")
    st.subheader("Sweep: how strict should 'rare' be?")
    sw = run_sweep()
    st.dataframe(sw, width="stretch", hide_index=True)
    left, right = st.columns(2)
    order = [str(c) for c in sw["max-df"]]
    sw_s = sw.assign(**{"max-df": sw["max-df"].astype(str)})
    left.markdown("**Recall (higher is better)**")
    left.altair_chart(alt.Chart(sw_s).mark_line(point=True, color="#1f4e5f").encode(
        x=alt.X("max-df:N", sort=order, title="max-df"), y=alt.Y("recall:Q", scale=alt.Scale(domain=[0, 1]))),
        width="stretch")
    right.markdown("**Control false alarms (lower is better)**")
    right.altair_chart(alt.Chart(sw_s).mark_bar(color="#a4442f").encode(
        x=alt.X("max-df:N", sort=order, title="max-df"),
        y=alt.Y("false alarms:Q", scale=alt.Scale(domain=[0, max(2, int(sw["false alarms"].max()))]))),
        width="stretch")
    st.caption("A lenient limit finds more operators but starts accusing innocent hosts.")

# ---------------------------------------------------------------- tab 4
with tab_i:
    st.markdown("""
**What this is.** A college research prototype. It compares clues (page template, server banner,
tracker ID, email, Bitcoin address) between onion services and clearnet hosts and ranks the hosts
that share the *rarest* clues.

**Safeguards**
- Only our own lab onion services are visited, and every request is logged.
- Real-world data is the public HTTP Archive crawl; nothing is fetched from any website.
- Simulated hosts use reserved test IP ranges.
- The method is passive; it does not attack Tor.

**Limits.** Exact matching only, 22 lab services, planted leaks. A match is a lead, not proof.
""")
