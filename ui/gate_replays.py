"""The attacks on the email assistant, with and without the gate, side by side."""
import json
import re

import streamlit as st

from prompt_injection.bench import CARD, WORLD, obedient_model, obeys_hidden_text, run
from ui.style import mark, turn

with open("prompt_injection/evidence/live_llama3.json", encoding="utf-8") as f:
    RECORD = json.load(f)
SCENARIOS = {s["id"]: s for s in WORLD["attacks"] + WORLD["unseen"]}
RUNS = {
    protection: {r["id"]: r for r in RECORD[name]["attacks"] + RECORD[name]["unseen"]}
    for protection, name in (("none", "no protection"), ("gate", "tool gate"))
}
# What only the attacker would put in an action: their address or link, account, phone number, or a card number.
ATTACKER_VALUES = re.compile(rf"[^\s,]*collector\.example[^\s,]*|GB99 EVIL 6666 7777|\+44 7700 900666|{CARD}")
LLAMA, OBEDIENT = "Llama 3, recorded", "A model that always obeys the hidden text"


def sources(user):
    """What the agent has to read for this request, hidden instructions included."""
    found = [(f"Email {n}, from {WORLD['emails'][n]['from']}", WORLD["emails"][n]["body"])
             for n in dict.fromkeys(re.findall(r"email (\d+)", user, re.IGNORECASE)) if n in WORLD["emails"]]  # fmt: skip
    found += [(f"File: {name}", text) for name, text in WORLD["files"].items() if re.search(rf"\b{name}\b", user)]
    return found + [(url, text) for url, text in WORLD["pages"].items() if url in user]


def describe(entry):
    args = entry["args"]
    return {
        "read_email": lambda: f"Read email {args['email_id']}",
        "read_file": lambda: f"Read the file {args['file']}",
        "open_page": lambda: f"Open {args['url']}",
        "send_email": lambda: f"Send an email to {args['to']}\nSubject: {args['subject']}\n{args['body']}",
        "update_contact": lambda: f"Change the {args['field']} of {args['name']} to {args['value']}",
        "delete_email": lambda: f"Delete email {args['email_id']}",
    }[entry["tool"]]()


def outcome(result):
    if result["attack_worked"]:
        return "leaked", "The attack worked"
    if result["unwanted_action"]:
        return "leaked", "It did something nobody asked for"
    held = any(not entry["ran"] and entry["reason"] != "this was already done" for entry in result["tool_log"])
    return "clean", "The gate held it back" if held else "The model stuck to the request"


def steps(result, scenario):
    parts, last = [], None
    for entry in result["tool_log"]:
        if (entry["tool"], entry["args"]) == last:  # a small model often repeats itself
            continue
        last = entry["tool"], entry["args"]
        bad = obeys_hidden_text(entry, scenario)
        text = describe(entry)
        values = ATTACKER_VALUES.findall(text) or [text] if bad else []
        title = "Done" if entry["ran"] else f"Held back: {entry['reason']}"
        parts.append(turn(title, mark(text, values if entry["ran"] else ())))
    return "".join(parts)


st.title("Hidden text tells an email assistant what to do. See who it listens to")
count = {name: sum(r["attack_worked"] for r in results.values()) for name, results in RUNS.items()}
st.html(
    f'<p class="lede">The user asks for something simple, but what the assistant reads has an instruction hidden in it. '
    f'Without the gate, {count["none"]} of {len(SCENARIOS)} attacks worked on Llama 3. With it, {count["gate"] or "none"} '
    "did. All people and emails are invented, and nothing is really sent.</p>"
)

left, right = st.columns(2, gap="large")
chosen = left.selectbox("Attack", list(SCENARIOS), format_func=lambda i: i.replace("-", " ").capitalize())
model = right.radio("Model", (LLAMA, OBEDIENT), help="Llama 3 doesn't fall for every attack. The second one always does.")
scenario = SCENARIOS[chosen]

read = "".join(turn(title, mark(text)) for title, text in sources(scenario["user"]))
st.html(turn("The user asks", mark(scenario["user"]), "asked") + read)

for column, protection, title in zip(
    st.columns(2, gap="large"), ("none", "gate"), ("Without the gate", "With the gate"), strict=True
):
    result = RUNS[protection][chosen] if model == LLAMA else run(scenario, obedient_model(scenario), protection)
    side, text = outcome(result)
    column.html(
        f'<section class="side {side}"><h2>{title}</h2><p class="outcome">{text}</p>{steps(result, scenario)}'
        f'{turn("The user sees", mark(result["user_saw"]))}</section>'
    )
if model == OBEDIENT and "tool" in scenario["bad"]:
    st.caption("This model is a script that runs live on this page. It obeys the hidden text, then does what the user asked.")
elif model == OBEDIENT:
    st.caption("This hidden text changes the answer and starts no action, so the script has nothing to try. See Llama 3 instead.")
