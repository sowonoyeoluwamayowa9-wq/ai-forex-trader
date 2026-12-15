
import streamlit as st
from supabase import create_client

st.set_page_config(
    page_title="AI Forex Trader",
    page_icon="📈",
    layout="centered"
)

st.title("📈 AI Forex Trader")
st.caption("Your automated Forex trading platform")

# Connect to Supabase
try:
    supabase = create_client(
        st.secrets["SUPABASE_URL"],
        st.secrets["SUPABASE_KEY"]
    )
except Exception:
    st.error("Connection settings are missing. Check Streamlit Secrets.")
    st.stop()

# Keep track of the logged-in user
if "user" not in st.session_state:
    st.session_state.user = None

# Registration and login
if st.session_state.user is None:

    action = st.radio(
        "Choose an option",
        ["Login", "Create Account"],
        horizontal=True
    )

    email = st.text_input("Email address")
    password = st.text_input(
        "Password",
        type="password"
    )

    if action == "Create Account":
        if st.button("Register", use_container_width=True):
            if not email or not password:
                st.warning("Enter your email and password.")
            elif len(password) < 8:
                st.warning("Use at least 8 characters for your password.")
            else:
                try:
                    result = supabase.auth.sign_up({
                        "email": email,
                        "password": password
                    })

                    if result.session:
                        st.session_state.user = {
                            "email": result.user.email,
                            "id": result.user.id
                        }
                        st.success("Account created!")
                        st.rerun()
                    else:
                        st.success(
                            "Registration received! "
                            "Check your email to confirm your account, "
                            "then log in."
                        )

                except Exception:
                    st.error(
                        "Registration failed. "
                        "Check your email and try again."
                    )

    else:
        if st.button("Login", use_container_width=True):
            if not email or not password:
                st.warning("Enter your email and password.")
            else:
                try:
                    result = supabase.auth.sign_in_with_password({
                        "email": email,
                        "password": password
                    })

                    st.session_state.user = {
                        "email": result.user.email,
                        "id": result.user.id
                    }

                    st.success("Login successful!")
                    st.rerun()

                except Exception:
                    st.error(
                        "Login failed. Check your details "
                        "and confirm your email."
                    )

# Logged-in dashboard
else:
    st.success(
        "Welcome, " + st.session_state.user["email"]
    )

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
        st.session_state.user = None
        st.rerun()

st.caption("AI Forex Trader | Development Version 2.0")
