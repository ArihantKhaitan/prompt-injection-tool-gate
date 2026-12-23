"""The demo of the tool gate: `streamlit run gate_demo.py`. Works without Ollama."""
import streamlit as st

from ui.style import apply_style

st.set_page_config(page_title="Tool gate", page_icon=":material/front_hand:", layout="wide")
page = st.navigation(
    [
        st.Page("ui/gate_replays.py", title="Attack replays", icon=":material/compare:", default=True),
        st.Page("ui/gate_playground.py", title="Try the gate", icon=":material/science:"),
    ],
    position="top",
)
apply_style()
page.run()
