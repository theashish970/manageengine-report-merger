import re
import io
from datetime import datetime
from typing import Optional, Tuple, List

import pandas as pd
import streamlit as st

# ---------- Helpers ----------
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d{1,2})\.){3}(?:25[0-5]|2[0-4]\d|1?\d{1,2})\b")

DATE_TOKENS = ["date", "timestamp", "time", "datetime", "date/time", "date time"]
MIN_TOKENS = ["minimum", "min"]
MAX_TOKENS = ["maximum", "max"]
AVG_TOKENS = ["average", "avg", "average in %", "average %", "avg %", "utilization", "utilization %"]

def sniff_read_csv(filelike) -> pd.DataFrame:
    """
    Try to robustly read a CSV with unknown delimiter/encoding using pandas.
    """
    try:
        filelike.seek(0)
    except Exception:
        pass
    try:
        df = pd.read_csv(filelike, sep=None, engine="python", encoding="utf-8")
        return df
    except Exception:
        try:
            filelike.seek(0)
            df = pd.read_csv(filelike, encoding="latin-1")
            return df
        except Exception:
            # ✅ Fixed: replaced deprecated error_bad_lines with on_bad_lines="skip"
            filelike.seek(0)
            return pd.read_csv(filelike, sep=",", engine="python", encoding="utf-8", on_bad_lines="skip")

def find_column_by_tokens(cols: List[str], tokens: List[str]) -> Optional[str]:
    lc = [c.lower().strip() for c in cols]
    for token in tokens:
        for i, c in enumerate(lc):
            if token in c:
                return cols[i]
    return None

def detect_ip_from_df(df: pd.DataFrame) -> Optional[str]:
    for col in df.columns:
        header = str(col).lower()
        if "ip" in header:
            try:
                vals = df[col].astype(str).dropna().unique()
                for v in vals:
                    m = IPV4_RE.search(v)
                    if m:
                        return m.group(0)
            except Exception:
                continue
    for col in df.columns:
        try:
            for v in df[col].astype(str).dropna().unique()[:50]:
                m = IPV4_RE.search(v)
                if m:
                    return m.group(0)
        except Exception:
            continue
    return None

def detect_ip_from_filename(fname: str) -> Optional[str]:
    m = IPV4_RE.search(fname)
    if m:
        return m.group(0)
    return None

def parse_datetime_field(value: str) -> Tuple[Optional[datetime], Optional[str]]:
    if pd.isna(value):
        return None, None
    s = str(value).strip()
    candidates = [
        "%m/%d/%Y %H:%M",
        "%m/%d/%Y %H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M",
        "%d-%b-%y %H:%M",
        "%d-%b-%Y %H:%M",
        "%m/%d/%y %H:%M",
        "%d/%m/%Y %H:%M",
        "%m-%d-%Y %H:%M",
        "%d.%m.%Y %H:%M",
    ]
    for fmt in candidates:
        try:
            dt = datetime.strptime(s, fmt)
            return dt, dt.strftime("%H:%M")
        except Exception:
            pass
    try:
        dt = pd.to_datetime(s, errors="coerce")
        if pd.isna(dt):
            return None, None
        return dt.to_pydatetime(), dt.strftime("%H:%M")
    except Exception:
        return None, None

def normalize_numeric(x):
    if pd.isna(x):
        return x
    s = str(x).strip().replace("%", "").replace(",", "")
    try:
        return float(s)
    except Exception:
        return s

# ---------- Streamlit UI ----------
st.set_page_config(page_title="ManageEngine Reports Merger", layout="wide")
st.title("📊 ManageEngine Monthly Reports Merger")
st.markdown("""
This app merges monthly CSV reports from **ManageEngine Application Manager** into one clean file.

It will:
- Split timestamps into `DATE` and `TIME`
- Detect or let you enter an IP address
- Keep Minimum, Maximum, and Average Utilization columns
- Export everything into one merged CSV
""")

uploaded = st.file_uploader("📁 Upload one or more monthly CSV files", type=["csv", "txt"], accept_multiple_files=True)
default_ip = st.text_input("🌐 Default IP address (if not found in file)", "")
force_date_col = st.text_input("📅 Column name for Date/Time (optional override)", "")

st.markdown("---")

if uploaded:
    results = []
    errors = []
    st.info(f"Processing {len(uploaded)} file(s)...")
    progress = st.progress(0)

    for idx, up in enumerate(uploaded):
        try:
            buf = io.BytesIO(up.getvalue())
            df = sniff_read_csv(buf)
            orig_cols = list(df.columns)

            date_col = force_date_col if force_date_col in orig_cols else find_column_by_tokens(orig_cols, DATE_TOKENS)
            min_col = find_column_by_tokens(orig_cols, MIN_TOKENS)
            max_col = find_column_by_tokens(orig_cols, MAX_TOKENS)
            avg_col = find_column_by_tokens(orig_cols, AVG_TOKENS)
            ip = detect_ip_from_df(df) or detect_ip_from_filename(up.name) or (default_ip.strip() if default_ip else None)

            if date_col is None:
                for col in orig_cols:
                    sample = df[col].astype(str).dropna().head(20).tolist()
                    parsed = sum(parse_datetime_field(v)[0] is not None for v in sample)
                    if parsed >= max(1, len(sample)//4):
                        date_col = col
                        break

            if date_col is None:
                errors.append(f"{up.name}: ❌ Could not find a date/timestamp column.")
                progress.progress((idx + 1) / len(uploaded))
                continue

            working = df.copy()
            date_vals, time_vals = [], []
            for v in working[date_col].astype(str).fillna(""):
                dt, time_str = parse_datetime_field(v)
                if dt is None:
                    date_vals.append(None)
                    time_vals.append(None)
                else:
                    date_vals.append(dt.strftime("%d-%b-%y"))
                    time_vals.append(time_str)
            working["DATE_PARSED"] = date_vals
            working["TIME_PARSED"] = time_vals

            norm_min = working[min_col].apply(normalize_numeric) if min_col else pd.NA
            norm_max = working[max_col].apply(normalize_numeric) if max_col else pd.NA
            norm_avg = working[avg_col].apply(normalize_numeric) if avg_col else pd.NA

            out_df = pd.DataFrame({
                "IP Address": [ip]*len(working),
                "DATE": working["DATE_PARSED"],
                "TIME": working["TIME_PARSED"],
                "Minimum": norm_min,
                "Maximum": norm_max,
                "Average Utilization %": norm_avg,
                "Source File": up.name
            })

            out_df = out_df[~out_df["DATE"].isna()]
            results.append(out_df)

        except Exception as e:
            errors.append(f"{up.name}: {e}")

        progress.progress((idx + 1) / len(uploaded))

    if not results:
        st.error("❌ No valid rows parsed from uploaded files.")
        for e in errors:
            st.write("• " + e)
    else:
        combined = pd.concat(results, ignore_index=True)
        combined = combined[["IP Address", "DATE", "TIME", "Minimum", "Maximum", "Average Utilization %", "Source File"]]
        st.success(f"✅ Merged {len(results)} file(s) — {len(combined)} rows total")
        st.dataframe(combined.head(50))

        csv_data = combined.to_csv(index=False).encode("utf-8")
        st.download_button("⬇️ Download merged CSV", data=csv_data, file_name="merged_manageengine_reports.csv", mime="text/csv")

        if errors:
            st.warning("⚠️ Some files had issues:")
            for e in errors:
                st.write("• " + e)
else:
    st.info("Upload CSV files above to start merging.")
