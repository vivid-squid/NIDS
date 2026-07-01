"""
Streamlit dashboard: upload a CSV of network flows (UNSW-NB15 schema),
get back predicted attack categories with confidence and MITRE ATT&CK
mapping.

Usage:
    streamlit run app.py
"""
import joblib
import pandas as pd
import plotly.express as px
import streamlit as st

from mitre_mapping import get_mitre_info
from train_model import apply_categorical_encoders, engineer_features

st.set_page_config(page_title="NIDS Dashboard", layout="wide")


@st.cache_resource
def load_artifacts():
    model = joblib.load("model.pkl")
    target_encoder = joblib.load("target_encoder.pkl")
    cat_encoders = joblib.load("categorical_encoders.pkl")
    feature_cols = joblib.load("feature_columns.pkl")
    return model, target_encoder, cat_encoders, feature_cols


def run_inference(raw_df, model, target_encoder, cat_encoders, feature_cols):
    df = engineer_features(raw_df)
    # Map any category unseen during training to "__unknown__" before
    # encoding — the saved encoders were fit with that class included,
    # so this can't raise on novel uploaded data.
    for col in cat_encoders:
        known = set(cat_encoders[col].classes_)
        df[col] = df[col].astype(str).where(df[col].astype(str).isin(known), "__unknown__")
    df = apply_categorical_encoders(df, cat_encoders)
    missing = [c for c in feature_cols if c not in df.columns]
    if missing:
        raise ValueError(f"Uploaded CSV is missing required columns: {missing}")
    X = df[feature_cols]
    proba = model.predict_proba(X)
    pred_idx = proba.argmax(axis=1)
    confidence = proba.max(axis=1)
    predicted_cat = target_encoder.inverse_transform(pred_idx)
    return predicted_cat, confidence


st.title("Network Intrusion Detection Dashboard")
st.caption("Upload network flow data (UNSW-NB15 schema) to classify traffic and map results to MITRE ATT&CK.")

uploaded_file = st.file_uploader("Upload a CSV of network flows", type="csv")

if uploaded_file is not None:
    try:
        model, target_encoder, cat_encoders, feature_cols = load_artifacts()
    except FileNotFoundError:
        st.error("Model artifacts not found. Run `python train_model.py` first.")
        st.stop()

    raw_df = pd.read_csv(uploaded_file)

    try:
        predicted_cat, confidence = run_inference(raw_df, model, target_encoder, cat_encoders, feature_cols)
    except Exception as e:
        st.error(f"Inference failed: {e}")
        st.stop()

    results = pd.DataFrame({
        "row": raw_df.index,
        "attack_type": predicted_cat,
        "confidence": confidence.round(3),
    })
    results["mitre_tactic"] = results["attack_type"].apply(lambda c: f"{get_mitre_info(c)['tactic_id']} - {get_mitre_info(c)['tactic_name']}")
    results["mitre_technique"] = results["attack_type"].apply(lambda c: f"{get_mitre_info(c)['technique_id']} - {get_mitre_info(c)['technique_name']}")

    total = len(results)
    flagged = results[results["attack_type"] != "Normal"]

    col1, col2 = st.columns(2)
    col1.metric("Total flows", total)
    col2.metric("Flagged (non-Normal)", len(flagged), f"{len(flagged) / total:.1%}")

    st.subheader("Flagged Events")
    if flagged.empty:
        st.info("No malicious traffic detected in this upload.")
    else:
        st.dataframe(flagged.sort_values("confidence", ascending=False), use_container_width=True)

    st.subheader("Attack Type Distribution")
    dist = results["attack_type"].value_counts().reset_index()
    dist.columns = ["attack_type", "count"]
    fig = px.bar(dist, x="attack_type", y="count", color="attack_type", title="Predicted Attack Type Distribution")
    st.plotly_chart(fig, use_container_width=True)
else:
    st.info("Upload a CSV to begin.")
