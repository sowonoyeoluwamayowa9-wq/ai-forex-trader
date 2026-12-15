import streamlit as st

st.set_page_config(
    page_title="AI Forex Trader",
    page_icon="📈",
    layout="wide"
)

st.title("📈 AI Forex Trader")

st.write("Welcome to your AI Forex Trading Platform!")

st.info("This is a demo platform. No real money is being traded.")

st.subheader("Trading Dashboard")

col1, col2, col3 = st.columns(3)

col1.metric("Demo Balance", "$1,000")
col2.metric("Open Trades", "0")
col3.metric("Today's Profit", "$0")

st.subheader("Forex Market")

st.write("EUR/USD: WAIT")
st.write("GBP/USD: WAIT")
st.write("USD/JPY: WAIT")

st.success("Your AI Forex platform is starting!")
