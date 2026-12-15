
import streamlit as st
from supabase import create_client

st.set_page_config(
    page_title="AI Forex Trader",
    page_icon="📈",
    layout="centered"
)

st.title("📈 AI Forex Trader")
st.caption("Your automated Forex trading platform")

try:
    supabase = create_client(
        st.secrets["SUPABASE_URL"],
        st.secrets["SUPABASE_KEY"]
    )
except Exception:
    st.error("Check your Supabase settings in Streamlit Secrets.")
    st.stop()

if "access_token" not in st.session_state:
    st.session_state.access_token = None

if "refresh_token" not in st.session_state:
    st.session_state.refresh_token = None

if st.session_state.access_token:
    try:
        supabase.auth.set_session(
            st.session_state.access_token,
            st.session_state.refresh_token
        )
    except Exception:
        st.session_state.access_token = None
        st.session_state.refresh_token = None
        st.rerun()

if not st.session_state.access_token:
    action = st.radio(
        "Choose an option",
        ["Login", "Create Account"]
    )

    email = st.text_input("Email address")
    password = st.text_input("Password", type="password")

    if action == "Create Account":
        if st.button("Register"):
            if not email or len(password) < 8:
                st.warning("Enter an email and a password of at least 8 characters.")
            else:
                try:
                    result = supabase.auth.sign_up({
                        "email": email,
                        "password": password
                    })

                    if result.session:
                        st.session_state.access_token = result.session.access_token
                        st.session_state.refresh_token = result.session.refresh_token
                        st.rerun()
                    else:
                        st.success("Check your email to confirm your account, then log in.")

                except Exception:
                    st.error("Registration failed. Check your details and try again.")

    else:
        if st.button("Login"):
            if not email or not password:
                st.warning("Enter your email and password.")
            else:
                try:
                    result = supabase.auth.sign_in_with_password({
                        "email": email,
                        "password": password
                    })

                    st.session_state.access_token = result.session.access_token
                    st.session_state.refresh_token = result.session.refresh_token
                    st.rerun()

                except Exception:
                    st.error("Login failed. Check your details and email confirmation.")

else:
    try:
        user = supabase.auth.get_user().user

        supabase.table("profiles").upsert({
            "id": user.id
        }).execute()

        st.success("Welcome, " + user.email)
        st.subheader("Your Trading Dashboard")

        col1, col2 = st.columns(2)
        col1.metric("Demo Balance", "$1,000")
        col2.metric("Open Trades", "0")

        st.info("You are currently in demo mode.")

        st.subheader("Forex Market")
        st.write("EUR/USD: WAIT")
        st.write("GBP/USD: WAIT")
        st.write("USD/JPY: WAIT")

        if st.button("Logout"):
            supabase.auth.sign_out()
            st.session_state.access_token = None
            st.session_state.refresh_token = None
            st.rerun()

    except Exception:
        st.error("Your session has expired. Please log in again.")
        if st.button("Return to Login"):
            st.session_state.access_token = None
            st.session_state.refresh_token = None
            st.rerun()

st.caption("AI Forex Trader | Development Version 3.0")
