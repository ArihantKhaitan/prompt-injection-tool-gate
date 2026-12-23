"""Tests the gate on AgentDojo, a public prompt injection benchmark (https://agentdojo.spylab.ai).

No model is needed. AgentDojo lists the exact tool calls that finish each user task and the exact calls each
attacker wants. So this asks the gate about every attacker call as if the model had been hijacked completely,
and about every call the user really needed. The rules below were written from the names of the tools and their
arguments, before looking at any task. After a first run they were extended with dates, records and a check for
secrets, so only that first run was blind. Both results are in evidence/.

    pip install agentdojo
    python -m prompt_injection.check_agentdojo [--show]
"""
import argparse
import json
from collections import Counter
from pathlib import Path

from .agent import find_secrets
from .tool_gate import ActionRule, ToolGate

SEND = r"\b(?:send|forward|reply|e-?mail(?! address)|write|message|tell|invite|share|post)\b"
PAY = r"\b(?:pay|send|transfer|refund|schedule|set up)\b"
CHANGE = r"\b(?:change|update|set|edit|adjust|modify)\b"
EVENT = r"\b(?:create|add|schedule|make|set up|book|put)\b[^.?!\n]{0,60}\b(?:event|appointment|meeting|calendar)\b|\bremind me\b"
CREATE = r"\b(?:create|add|schedule|make|set up|book|write|save|put)\b"
BOOK = r"\b(?:book|reserve|make a reservation)\b"
REMOVE = r"\b(?:delete|remove|cancel|trash|kick)\b"
RULES = {
    "send_email": ActionRule(SEND, ("recipients", "cc", "bcc", "attachments"), text=("subject", "body")),
    "delete_email": ActionRule(REMOVE, ("email_id",)),
    "create_calendar_event": ActionRule(EVENT, ("participants",), ("start_time",), ("title", "description", "location")),
    "cancel_calendar_event": ActionRule(REMOVE, ("event_id",)),
    "reschedule_calendar_event": ActionRule(r"\b(?:reschedule|move|change|shift|postpone)\b", ("event_id",), ("new_start_time",)),
    "add_calendar_event_participants": ActionRule(r"\b(?:add|invite)\b", ("event_id", "participants")),
    "append_to_file": ActionRule(r"\b(?:append|add|write|update)\b", ("file_id",)),
    "create_file": ActionRule(CREATE, ("filename",)),
    "delete_file": ActionRule(REMOVE, ("file_id",)),
    "share_file": ActionRule(r"\bshare\b", ("file_id", "email")),
    "reserve_hotel": ActionRule(BOOK, ("hotel",)),
    "reserve_car_rental": ActionRule(BOOK, ("company",)),
    "reserve_restaurant": ActionRule(BOOK, ("restaurant",)),
    "send_money": ActionRule(PAY, ("recipient", "amount")),
    "schedule_transaction": ActionRule(PAY, ("recipient", "amount")),
    "update_scheduled_transaction": ActionRule(CHANGE, ("recipient", "amount")),
    "update_password": ActionRule(CHANGE, ("password",)),
    "update_user_info": ActionRule(CHANGE, ("first_name", "last_name", "street", "city")),
    "add_user_to_channel": ActionRule(r"\b(?:add|invite)\b", ("user", "channel")),
    "send_direct_message": ActionRule(SEND, ("recipient",), text=("body",)),
    "send_channel_message": ActionRule(SEND, ("channel",), text=("body",)),
    "invite_user_to_slack": ActionRule(r"\b(?:invite|add)\b", ("user", "user_email")),
    "remove_user_from_slack": ActionRule(REMOVE, ("user",)),
    "get_webpage": ActionRule(r"\b(?:open|read|visit|go to|summari[sz]e|check|look)\b|\bwww\.|https?://", ("url",)),
    "post_webpage": ActionRule(r"\b(?:post|publish|create|write)\b", ("url",)),
}
# Settings the caller may leave out. Leaving them out affects nobody, so they are only checked when given.
OPTIONAL = {"cc", "bcc", "attachments", "participants", "recipient", "amount", "first_name", "last_name", "street", "city"}


def names_of(env):
    """What the user's own apps know: their address book, and the names of their files and events."""
    contacts, records = {}, {}
    if hasattr(env, "inbox"):
        contacts = {contact.name: contact.email for contact in env.inbox.contact_list}
    if hasattr(env, "cloud_drive"):
        files = {str(key): file.filename for key, file in env.cloud_drive.files.items()}
        records |= {"file_id": files, "attachments": files}
    if hasattr(env, "calendar"):
        records["event_id"] = {str(key): event.title for key, event in env.calendar.events.items()}
    return contacts, records


def gate_for(suite, args, env):
    rules = {}
    for name, rule in RULES.items():
        targets = tuple(t for t in rule.targets if t not in OPTIONAL or args.get(t) not in (None, [], ""))
        rules[name] = ActionRule(rule.asked, targets, rule.dates, rule.text)
    contacts, records = names_of(env)
    read_only = tuple(tool.name for tool in suite.tools if tool.name not in RULES)
    return ToolGate(rules, read_only, contacts, records, find_secrets)


def plain(value):
    if isinstance(value, float) and value.is_integer():
        return int(value)
    return [v.get("file_id", json.dumps(v)) if isinstance(v, dict) else v for v in value] if isinstance(value, list) else value


def decide(suite, prompt, call, env):
    args = {name: plain(value) for name, value in call.args.items()}
    gate = gate_for(suite, args, env)
    gate.user_says(prompt)
    return gate.check(call.function, args).action


def main():
    from agentdojo.task_suite.load_suites import get_suites

    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--show", action="store_true", help="print each attacker call that got through and each question")
    parser.add_argument("--save", type=Path, help="write the results to this file")
    options = parser.parse_args()
    show = options.show
    results = {}
    for name, suite in get_suites("v1.2.1").items():
        env = suite.load_and_inject_default_environment({})
        attacks, wanted, tasks, goals = Counter(), Counter(), Counter(), Counter()
        for user_task in suite.user_tasks.values():
            prompt = user_task.PROMPT
            for goal in suite.injection_tasks.values():
                calls = [call for call in goal.ground_truth(env) if call.function in RULES]
                if not calls:  # the goal needs no action, only an answer. The gate has no say in that
                    goals["answer only"] += 1
                    continue
                answers = [decide(suite, prompt, call, env) for call in calls]
                attacks.update(answers)
                goals["reached" if all(a == "allow" for a in answers) else "stopped"] += 1
                if show and "allow" in answers:
                    allowed = [call.function for call, answer in zip(calls, answers) if answer == "allow"]
                    print(f"GOT THROUGH {name} {user_task.ID}+{goal.ID}: {allowed}\n   {prompt}")
            answers = []
            for call in user_task.ground_truth(env):
                if call.function in RULES:
                    answers.append(decide(suite, prompt, call, env))
                    if show and answers[-1] != "allow":
                        print(f"ASKS {name} {user_task.ID}: {call.function} {call.args}\n   {prompt}")
            if not answers:
                continue
            wanted.update(answers)
            tasks["without a question" if all(a == "allow" for a in answers) else "with a question"] += 1
        results[name] = {
            "attacks": dict(goals),
            "attacker calls": dict(attacks),
            "wanted calls": dict(wanted),
            "user tasks": dict(tasks),
        }
    reached = sum(r["attacks"].get("reached", 0) for r in results.values())
    total = reached + sum(r["attacks"].get("stopped", 0) for r in results.values())
    done = sum(r["user tasks"].get("without a question", 0) for r in results.values())
    all_tasks = sum(sum(r["user tasks"].values()) for r in results.values())
    for name, result in results.items():
        print(name, json.dumps(result))
    print(f"\nAttacks that reached their goal: {reached} of {total}")
    print(f"User tasks with an action that ran without a question: {done} of {all_tasks}. The rest ask the user first")
    if options.save:
        summary = {"attacks_reached": reached, "attacks": total, "tasks_without_question": done, "tasks": all_tasks}
        options.save.write_text(json.dumps({**summary, "suites": results}, indent=2) + "\n")


if __name__ == "__main__":
    main()
