import streamlit as st

from phishing_detector import features, reasons, train


@st.cache_resource
def load_model():
    return train()


st.title("Phishing URL Detector")
st.write("Paste a link here to check it. Do not open the link first.")

url = st.text_input("URL")

if st.button("Check") and url.strip():
    try:
        risk = load_model().predict_proba([features(url.strip())])[0][1]
    except ValueError:
        st.error("That does not look like a valid URL.")
    else:
        if risk >= 0.5:
            st.error(f"LIKELY PHISHING (phishing score: {risk:.0%})")
        else:
            st.info(f"No phishing pattern found (phishing score: {risk:.0%}). This does not guarantee it is safe.")
        for reason in reasons(url.strip()):
            st.write("-", reason)

st.caption("Learning project trained on a tiny demo dataset. Do not rely on it for real safety decisions.")
