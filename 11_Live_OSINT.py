import streamlit as st
import streamlit.components.v1 as components
import requests
import pandas as pd
from datetime import datetime, timezone

from core.state import inject_theme

st.set_page_config(page_title="ARGUS · Live OSINT", layout="wide")
inject_theme()

st.title("Live Global OSINT & OSIRIS")
st.caption("Real-time USGS earthquake feed, CISA KEV vulnerabilities, and embedded OSIRIS global map.")

@st.cache_data(ttl=300)
def fetch_usgs_earthquakes():
    url = "https://earthquake.usgs.gov/earthquakes/feed/v1.0/summary/4.5_day.geojson"
    try:
        resp = requests.get(url, timeout=10)
        resp.raise_for_status()
        rows = []
        for feature in resp.json().get("features", []):
            props = feature.get("properties", {})
            coords = feature.get("geometry", {}).get("coordinates", [None, None, None])
            ts = props.get("time")
            time_utc = (
                datetime.fromtimestamp(ts / 1000, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
                if ts else "N/A"
            )
            rows.append({
                "Magnitude": props.get("mag"),
                "Location": props.get("place"),
                "Time (UTC)": time_utc,
                "lat": coords[1],
                "lon": coords[0],
                "Details": props.get("url"),
            })
        return pd.DataFrame(rows)
    except requests.RequestException as e:
        st.error(f"Failed to fetch USGS feed: {e}")
        return pd.DataFrame()

@st.cache_data(ttl=600)
def fetch_cisa_kev():
    url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    try:
        resp = requests.get(url, timeout=10)
        resp.raise_for_status()
        vulns = resp.json().get("vulnerabilities", [])
        df = pd.DataFrame(vulns)
        if not df.empty:
            cols = ["cveID", "vendorProject", "product", "vulnerabilityName", "dateAdded"]
            return (
                df[[c for c in cols if c in df.columns]]
                .sort_values(by="dateAdded", ascending=False)
                .head(20)
            )
        return df
    except requests.RequestException as e:
        st.error(f"Failed to fetch CISA KEV feed: {e}")
        return pd.DataFrame()

OSIRIS_URL = (
    "https://osirisai.live/"
    "?layers=maritime,satellites,cctv,live_news,earthquakes,"
    "global_incidents,cables,sdk_sea,sdk_air,sdk_naval"
)

tab_feeds, tab_osiris = st.tabs(["Live OSINT Feeds", "OSIRIS Live Map"])

with tab_feeds:
    col1, col2 = st.columns([3, 1])
    with col2:
        if st.button("Refresh Feeds"):
            st.cache_data.clear()
            st.rerun()

    st.subheader("USGS Earthquakes (M4.5+ | Past 24h)")
    eq_df = fetch_usgs_earthquakes()
    if not eq_df.empty:
        st.map(eq_df[["lat", "lon"]])
        st.dataframe(
            eq_df[["Magnitude", "Location", "Time (UTC)", "Details"]],
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info("No earthquake data available right now.")

    st.divider()

    st.subheader("Latest Exploited Vulnerabilities (CISA KEV)")
    kev_df = fetch_cisa_kev()
    if not kev_df.empty:
        st.dataframe(kev_df, use_container_width=True, hide_index=True)

with tab_osiris:
    st.link_button("Open OSIRIS in Full Tab", OSIRIS_URL)
    st.caption("If the embedded panel below is blocked by browser security headers, use the button above.")
    components.iframe(OSIRIS_URL, height=650, scrolling=True)
