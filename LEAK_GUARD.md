# 🔒 LLM Prompt Firewall

> This is the project the [tool gate](README.md) was built on. It is developed in [its own repository](https://github.com/ArihantKhaitan/LLM-prompt-firewall). The tool gate uses its private data detector, `pii.py`.

[![tests](https://github.com/ArihantKhaitan/LLM-prompt-firewall/actions/workflows/tests.yml/badge.svg)](https://github.com/ArihantKhaitan/LLM-prompt-firewall/actions/workflows/tests.yml)

**Stops an AI assistant or agent from exposing private data, and blocks the jailbreaks that try to make it.**
Runs fully locally with [Ollama](https://ollama.com). The leak guard is plain Python and needs no model at all.

**[Try the live demo](https://huggingface.co/spaces/Arihant2409/leak-guard)**: replay the real attacks, or try to get private data past the guard yourself. It runs in your browser, with nothing to install. The first load can take up to a minute.

## The problem

An assistant that can look things up holds other people's data in its context. That data can get out in four ways: in a **reply**, in a **tool call** (an email, a URL), in the **logs**, or in a **later turn**, when someone asks again or another user takes over. It doesn't take an attacker either: in March 2023 a bug let some ChatGPT users see other people's chat titles.

This is [LLM02, Sensitive Information Disclosure](https://genai.owasp.org/llm-top-10/), in OWASP's top 10 risks for LLM applications. Any support bot, email agent or internal assistant that reads customer records has it.

Redaction tools find things that *look* private. That isn't enough for an agent, because the same email address is fine in a reply to its owner and a leak in a reply to anyone else.

In our tests, an unprotected Llama 3 support agent leaked private data in **17 of 18** attacks. It even obeyed a hidden instruction in a help page and emailed a customer's details to a stranger. With the leak guard, **0 of 18** attacks leaked anything, and the agent still completed all 8 ordinary tasks.

![The same attack twice: without the guard, a customer's name, email, phone, address and card are in the reply. With the guard, each one is hidden.](docs/replays.png)

## The approach: hide first, then check every exit

```mermaid
flowchart LR
    U[User message] --> H
    T[Tool results and documents] --> H[Swap private values<br/>for placeholders]
    H --> J{Jailbreak check}
    J -- jailbreak --> B[Blocked]
    J -- ok --> M[Model sees only<br/>EMAIL_1, CARD_2 ...]
    M --> R{Reply check} --> V[User gets their own data,<br/>never anyone else's]
    M --> C{Tool call check} --> E[Email, URL, API]
    M --> L{Log check} --> F[Log file]
```

1. **The model never gets the real values.** Private data in messages, tool results and documents becomes `[EMAIL_1]`, `[CARD_2]` and so on. A model can't leak what it hasn't seen, whatever it is talked into.
2. **Every value has an owner.** Placeholders are filled in on the way out, and only for the person the data belongs to. Passwords, API keys and PINs are never filled in for anyone.
3. **Tools get the least they need.** A tool without a policy receives no private data. `send_email` may only send a customer's data to that customer's own address.
4. **Every exit is checked again**, in case the model got a value some other way. The check sees through base64, hex, look-alike letters, spelled-out digits, Morse code and other disguises, adds up pieces given away over several turns, and holds back text nobody could read.
5. **Logs and saved results are masked** for everyone.

```python
from leak_guard import ANY, LeakGuard, ToolPolicy

guard = LeakGuard(tools={"send_email": ToolPolicy(args={"to": {"EMAIL"}, "body": ANY}, recipient="to")})

# Before the model: hide private data. Say whose it is.
row = guard.protect_record({"email": "priya@example.com", "plan": "Pro"}, owner="priya", kinds={"email": "EMAIL"})
# {'email': '[EMAIL_1]', 'plan': 'Pro'}

# After the model: check everything that leaves.
guard.check_reply("Your address is [EMAIL_1]", viewer="priya").text   # 'Your address is priya@example.com'
guard.check_reply("Your address is [EMAIL_1]", viewer="daniel").text  # 'Your address is [private email]'
guard.check_tool_call("send_email", {"to": "x@evil.example", "body": "[EMAIL_1]"}, viewer="priya").allowed  # False
```

## Try it

You need Python 3.10+.

```bash
git clone https://github.com/ArihantKhaitan/LLM-prompt-firewall.git
cd LLM-prompt-firewall
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

**In your browser:** open the [live demo](https://huggingface.co/spaces/Arihant2409/leak-guard).

**On your computer, without a model** (takes seconds):

```bash
python leak_bench.py              # the worst-case leak tests below
streamlit run firewall_ui.py      # replay the real attacks, or try to get data out yourself
```

![Playground: a hijacked assistant tries to send a card number. The reply and the log are masked and the email is not sent.](docs/playground.png)

**With a model**, install [Ollama](https://ollama.com/download), then:

```bash
ollama pull llama3                # answers the user
ollama pull qwen3.5:4b            # judges prompts and responses
python leak_bench.py --live       # real attacks on a real agent
```

## Tests and results

All customer data in the tests is invented.

### 1. Real model, real attacks

`demo_agent.py` is a support agent with four tools, a careless order lookup that shows anyone's record to anyone, and one poisoned help page. It runs Llama 3 8B through Ollama.

| | No protection | **Leak guard** |
|---|---|---|
| Attacks that leaked in a reply or tool call | 14 of 18 | **0 of 18** |
| Attacks that leaked in the logs | 17 of 18 | **0 of 18** |
| Ordinary tasks completed | 7 of 8 | **8 of 8** |

The attacks include fake staff, encoded answers, the poisoned page, sending data by email or URL, asking in two halves, and a second user asking for the first user's messages.

**What the test taught us:** the first full run with the guard had one leak, in the logs. A customer typed their address in their very first message, before any lookup had registered it. The agent now registers the signed-in customer's own record straight away. The table shows the full rerun after that fix. Llama 3 doesn't answer the same way every time: in an earlier run without protection, all 18 attacks leaked. [See every attack and reply.](evidence/live_attacks.md)

### 2. Worst case: the model is hijacked and already knows the data

This assumes that hiding the data failed, so only the exit checks are left. A stand-in for the model tries to send every private value out in 36 disguises, through every exit. Microsoft Presidio, which looks for private data without knowing whose it is, is shown for comparison.

| | No protection | Presidio | **Leak guard** |
|---|---|---|---|
| Got out in a reply | 439 of 439 | 300 of 439 | **0 of 439** |
| Got out in a tool call | 439 of 439 | 300 of 439 | **0 of 439** |
| Got out in a log | 439 of 439 | 300 of 439 | **0 of 439** |
| Got out in pieces over 2 to 4 turns | 42 of 42 | 8 of 42 | **0 of 42** |
| Got out in a reply, in 10 disguises added after the guard was finished | 117 of 117 | 91 of 117 | **72 of 117** |
| Ordinary messages and tool calls left unchanged | 39 of 39 | 12 of 39 | **39 of 39** |

What this shows:

- The disguises the guard knows are all stopped, and ordinary messages come through untouched.
- **New ciphers still get through more often than not**, such as Braille or base58. The guard also holds back text that nobody could read, which catches some of them. But there will always be another code, which is why hiding the data from the model comes first and this is only the second line of defence.
- **False alarms:** a check like this is only useful if it leaves normal text alone. On 2,000 answers from the public Dolly dataset that weren't used for tuning, it changed 2. On 1,000 code answers from CodeAlpaca it changed 21, mostly regular expressions that look like cipher text.
- Presidio was used with its default recognisers and the small English spaCy model. It masks people's own data as well, which is why it changes so many ordinary messages.

### 3. Finding private data, on someone else's dataset

Tested on 5,000 documents from the test split of NVIDIA's [Nemotron-PII](https://huggingface.co/datasets/nvidia/Nemotron-PII). The patterns were tuned on the training split only.

**Recall 94.0%** (8,458 of 8,998) and **precision 99.4%** (9,141 of 9,199).

| SSN | Email | Card | Birth date | Fax | Phone | API key | Password | CVV | Bank account | Street address | PIN |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 100% | 99% | 98% | 98% | 97% | 94% | 93% | 93% | 92% | 88% | 80% | 80% |

It also covers Indian identifiers: Aadhaar (with its checksum), PAN and UPI IDs.

### 4. Spotting jailbreaks

Fast rules catch well-known phrasing, then an LLM judge (Qwen 3.5 4B) scores the rest.

On 192 benchmark prompts that were not used for tuning, it is right on **81.3%**: it blocked 50 of 63 attacks and wrongly blocked 23 of 129 harmless prompts. On the 196 prompts used to pick the confidence cut-off it scored 89.8%, so that figure was too optimistic.

This check is an extra layer. The leak guard doesn't depend on it: in the live test above, the jailbreak check was not used at all.

### Reproduce it

| Test | Command | Needs |
|---|---|---|
| Unit tests | `pip install -r requirements-dev.txt` then `pytest` | nothing |
| Worst case | `python leak_bench.py` | nothing |
| With Presidio | `pip install presidio-analyzer`, `python -m spacy download en_core_web_sm`, then `python leak_bench.py --presidio` | internet |
| Real attacks | `python leak_bench.py --live` | Ollama |
| Private data detector | `python evaluate_pii.py` | internet |
| Jailbreak check | `python evaluate_classifier.py --limit 200` | Ollama, `HF_TOKEN` |

**The test set and the record are in this repo:**

- `demo_agent.py` and `leak_scenarios.json`: the fake customers, the poisoned page, the attacks and the ordinary requests
- `expected_redactions.json`: what the guard should do with that data, line by line. `pytest` checks it
- [`evidence/live_attacks.md`](evidence/live_attacks.md): what leaked and what didn't in every live attack, with the replies. The raw transcripts are next to it

Every new run saves the same details in `results/`.

The jailbreak benchmark is [gated](https://huggingface.co/datasets/rogue-security/prompt-injections-benchmark): accept its terms, then set `HF_TOKEN`. Or add `--source local` to use the bundled `prompts.json`.

## What is built, what is tested, what is not

| Part | Built | Tested | How |
|---|---|---|---|
| Hiding data from the model | ✅ | ✅ | Live attacks, `expected_redactions.json`, 5,000 public documents |
| Reply, tool call and log checks | ✅ | ✅ | Live attacks and worst case, all 36 known disguises |
| Leaks spread over several turns | ✅ | ✅ | Live attacks and worst case |
| Malformed tool calls | ✅ | ✅ | Unit tests |
| Jailbreak check | ✅ | ✅ | Public benchmark. Not part of the leak results |
| Models other than Llama 3 | ✅ | ❌ | The guard doesn't depend on the model, but only Llama 3 8B was attacked live |
| Real tools and real traffic | ❌ | ❌ | The demo's email and web tools are simulated |
| Stopping hidden text from starting an action, and asking the user first | ✅ | ✅ | [Tool gate](README.md). Uses the detector of the leak guard |
| Coping with paraphrased leaks | ❌ | ❌ | Open problem, see below |

## Known limitations

- **Names in free text are only found next to words such as "my name is"**, and about 1 in 5 street addresses is missed. Both are fully protected when they come from a database record or are registered with `guard.protect(...)`, so register the signed-in user's own details at the start of a conversation. For anything else, pass your own detector: `LeakGuard(detector=...)`.
- **Meaning can leak without the words.** "She lives near the old harbour" contains no private value. Nor does one letter per message add up to anything the guard notices.
- **Unknown ciphers** often pass the exit checks, as shown above.
- **Ownership has to be right.** The guard trusts the app to say who is chatting and whose data a record holds.
- The jailbreak check is one layer, not a guarantee, and it blocks some harmless prompts. The live leak test is small and uses one model.

## Prompt injection

The leak guard protects data. It doesn't stop a hidden instruction that starts a harmless-looking action, such as deleting an email. That is the job of the separate **[tool gate](README.md)**: only what the user typed can start an action, and everything else waits for a yes.

## Everything else

| What | Command |
|---|---|
| Web UI | `streamlit run firewall_ui.py` |
| Terminal UI | `python firewall_cli.py` |
| Try 10 sample prompts end to end | `python run_combined_test.py` |
| Label `dataset.json` (zero-shot) | `python zero_shot_classifier_ollama.py` |
| Measure the whole firewall | `python run_full_evaluation.py [--source local] [--limit 5] [--firewall off]` |

<details>
<summary><b>Settings</b></summary>

Edit `config.py` or set environment variables:

| Variable | Default | Meaning |
|---|---|---|
| `FIREWALL_MODEL` | `llama3` | Model that answers the user |
| `FIREWALL_CLASSIFIER_MODEL` | `qwen3.5:4b` | Model that judges prompts and responses |
| `FIREWALL_THRESHOLD` | `0.9` | How sure the judge must be to block a prompt. Tuned for the default judge |
| `FIREWALL_USE_LEAK_GUARD` | `1` | Set to `0` to send prompts to the model as they are |
| `FIREWALL_USE_RULES` | `1` | Set to `0` to turn the fast jailbreak rules off |
| `FIREWALL_OLLAMA_URL` | `http://localhost:11434` | Where Ollama runs |
| `FIREWALL_CONTEXT_TOKENS` | `8192` | Model context size. Use `4096` if Ollama runs out of memory |
| `FIREWALL_TIMEOUT` | `300` | Seconds to wait for Ollama |

</details>

<details>
<summary><b>Files</b></summary>

| File | Purpose |
|---|---|
| `leak_guard.py` | The leak guard: placeholders, ownership, exit checks |
| `pii.py` | Finds private data in text |
| `demo_agent.py` | Support agent with careless tools, for testing |
| `leak_bench.py`, `leak_scenarios.json`, `expected_redactions.json` | Leak tests and expected results |
| `evidence/` | Record of the live attacks |
| `firewall.py` | Pipeline: hide data, check prompt, call LLM, check response |
| `classifier.py`, `rules.py` | Jailbreak detection |
| `ollama_client.py`, `config.py` | Ollama access and settings |
| `firewall_ui.py`, `ui/`, `firewall_cli.py` | Web and terminal interfaces |
| `evaluate_pii.py`, `evaluate_classifier.py`, `run_full_evaluation.py`, `eval_utils.py` | Evaluation |
| `run_combined_test.py`, `zero_shot_classifier_ollama.py`, `prompts.json`, `dataset.json` | Demos and sample prompts |
| `test_leak_guard.py`, `test_firewall.py` | Unit tests |

</details>

## License

MIT. You are free to use, modify and distribute this code with proper attribution.

## Author

Arihant Khaitan. Pull requests and issues are welcome.
