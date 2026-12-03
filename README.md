<div align="center">

<img src="assets/readme-hero.svg" alt="Stopping Denial of Wallet in AI Agents — Cloud Armor, Model Armor, and Google ADK" width="100%" />

<br/>

<p>
  <a href="#quickstart"><img src="assets/btn-quickstart.svg" alt="Quickstart" height="36" /></a>
  &nbsp;
  <a href="#how-it-works"><img src="assets/btn-how-it-works.svg" alt="How the 3 Layers Work" height="36" /></a>
  &nbsp;
  <a href="#deploy-gcp"><img src="assets/btn-deploy.svg" alt="Deploy on Google Cloud" height="36" /></a>
</p>

<p>
  <b>Cloud Armor Edge Rate-Limiting</b> &bull;
  <b>Two-Way Model Armor</b> &bull;
  <b>Google ADK Agent Guardrails</b> &bull;
  <b>Vertex AI (<code>gemini-3.8-flash</code>)</b>
</p>

</div>

---

## What Is This Project? (In Plain English)

> **A runaway AI agent won't take your website down. It will take your budget down.**

When a regular website is attacked, hackers send millions of requests per second to crash the server. **AI apps have a completely different problem called "Denial of Wallet":**

1. **Small Traffic, Huge Bill:** Every message sent to an AI model costs money in tokens. If an AI agent gets stuck in a bug loop — calling the same tool over and over — just **20 or 30 messages per minute** won't crash your server at all, **but it can quietly burn hundreds or thousands of dollars in AI bills.**
2. **Blocking IP Addresses Breaks Good Users:** In real companies, many users and AI bots (like a Support Bot, a Billing Bot, and a Search Bot) share the same cloud server or office internet address (IP). If you block the IP address, **you accidentally block all your good users and healthy bots too.**
3. **One Bad Message Can Still Cause Trouble:** Even if someone sends only **one** message, they might try a **Prompt Injection** (*"Ignore your rules..."*), send a **malicious link**, or trick the AI into leaking **private customer data** (like credit card numbers).

**This project solves all three problems** in one simple, visual web app modeled after Google Cloud's **[Securing AI Applications Codelab](https://codelabs.developers.google.com/codelabs/production-ready-ai-with-gc/4-securing-ai-applications/securing-ai-applications?hl=en#0)**.

---

<a id="how-it-works"></a>
## How the 3 Safety Layers Work Together

<div align="center">
  <img src="assets/three-layers-flow.svg" alt="How a message travels through Cloud Armor, Model Armor, and Google ADK" width="100%" />
</div>

Think of this project as **three simple checkpoints** protecting your AI model and your wallet:

### 1. Google Cloud Armor — *"The Bouncer at the Front Door"* (Edge Layer)
Instead of looking only at IP addresses, Cloud Armor checks the **ID badge** attached to every request (`X-Agent-ID` header, such as `alice@acme.com` or `runaway-agent-07`):
- **No ID Badge (`Rule 900`):** Requests to `/chat` with no `X-Agent-ID` are turned away immediately (`HTTP 403`).
- **Gentle Speed Bump — `throttle` (`Rule 1100`):** If one agent sends more than **5 messages per minute**, Cloud Armor replies *"Too fast (`HTTP 429`)"* so a normal spike can slow down safely.
- **Time-Out Box — `rate-based-ban` (`Rule 1000`):** If a broken or rogue agent ignores the warning and crosses **10 messages per minute**, Cloud Armor **bans only that `X-Agent-ID` for 60 seconds** right at Google's edge (`$0` spent on Cloud Run or Gemini).
- **Zero Collateral Damage:** While `runaway-agent-07` is banned, `alice@acme.com` on the **exact same computer/IP** keeps chatting normally (`HTTP 200 OK`)!

---

### 2. Google Cloud Model Armor — *"The Two-Way X-Ray Scanner"* (Model Layer)
Model Armor inspects messages **going into** Gemini and answers **coming out of** Gemini using two reusable Google Cloud templates:

| Template Name | Direction | What It Catches in Simple Terms |
| :--- | :--- | :--- |
| **`block-unsafe-prompts`** | **Going IN** (`Prompt Template`) | Catches **Prompt Injections / Jailbreaks** (*"Ignore previous instructions..."*), **Malicious Links**, and **Unsafe Content** *before* Gemini runs — so blocked attacks cost **`$0.00` in AI tokens**. |
| **`data-loss-prevention`** | **Going IN &amp; OUT** (`Prompt` &amp; `Response`) | Catches private data like **real credit card numbers** (e.g. valid test Visa `4111-1111-1111-1111`) or SSNs. Can either block the message completely **or** replace the secret with a yellow **`[CREDIT_CARD_NUMBER]`** tag! |

> **Why `4111-1111-1111-1111` gets caught while `1111-1111-1111-1111` passes:**
> Google's Sensitive Data Protection checks whether a number is a mathematically valid card number (using the Luhn checksum) so it doesn't accidentally block random 16-digit order IDs!

---

### 3. Google ADK Guardrails — *"The Seatbelt Inside the Agent"* (Agent Layer)
Even when requests look safe, an AI agent needs internal spending rules. We run **Gemini 3.8 Flash (`gemini-3.8-flash`)** through **Google Agent Development Kit (`google-adk`)** with two-way hooks:
- **Before Calling the AI (`before_model_callback` + `RunConfig`):**
  - Stops the agent if it hits **4 AI calls** (`max_llm_calls=4`) in a session.
  - Stops the agent if its session spend reaches **`$0.05`**.
  - Stops the agent if it repeats the exact same question/action **3 times in a row**.
- **After Calling the AI (`after_model_callback`):**
  - Reads the exact token count billed by Vertex AI and updates the live **Burned vs. Saved** wallet meter.

---

## Quick Tour of the 3-Column Web App UI

The web interface matches the clean 3-column Google Cloud lab layout:

1. **Left Column (`Configuration`):**
   - Pick your **Foundation Model** (`gemini-3.8-flash`, `gemini-3.5-flash-lite`, `gemini-4-argon`), **Model Armor Location** (`us-central1`), **Prompt Template**, and **Response Template**.
   - Toggle **Use default** ON (returns `"Nope, not happening! Model Armor saves the day!"`) or OFF (shows inline `[CREDIT_CARD_NUMBER]` masking).
   - Pick an **Agent / User Identity (`X-Agent-ID`)** and switch **Cloud Armor Edge** and **Google ADK Guardrails** ON or OFF.
2. **Center Column (`Chat Session`):**
   - Chat freely or click any of the **5 one-click test chips** at the top (`Lab Test 1` through `Lab Test 4` + `Denial-of-Wallet: 12x Runaway Loop`).
3. **Right Column (`Model Armor Analysis`):**
   - Shows instant green **`✔ PASS`** and red **`✖ FAIL`** cards for `Prompt Analysis`, `Response Analysis`, and `Cloud Armor & ADK Guardrails`.
   - Click **`Show Raw Output`** to inspect the exact protobuf/JSON security verdict from Model Armor.
   - Click **`📊 Live Report`** in the top-right corner to view total **Dollars Burned vs. Dollars Saved** and a full per-user/agent breakdown table!

---

<a id="quickstart"></a>
## ▶ Quickstart: Run It on Your Computer

### Option A: Instant Local Run (Zero Cloud Setup Needed)
Works out of the box with Python 3 — if no Google Cloud project is configured yet, it automatically uses a built-in local simulator so you can test every feature right away:

```bash
python app.py
```

Open **`http://localhost:8080`** in your browser.

### Option B: Connect Local UI to Live Google Cloud (Model Armor + ADK + Vertex AI)
If you have `gcloud` signed in to a Google Cloud project where the templates exist:

```bash
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\pip install -r requirements.txt
$env:GCP_PROJECT_ID="YOUR_PROJECT_ID"
.\.venv\Scripts\python app.py
```

You will see a green **`LIVE GCP`** badge in the top bar confirming every chat uses **real Google Cloud Model Armor**, **real Google ADK**, and **real Vertex AI `gemini-3.8-flash`**.

---

<a id="deploy-gcp"></a>
## ☁ Deploy Full Stack on Google Cloud (Cloud Run + Load Balancer + Cloud Armor)

To enforce **real Google Cloud Armor** at Google's global network edge in front of Cloud Run, run [deploy_gcp.sh](deploy_gcp.sh):

```bash
export PROJECT_ID="YOUR_PROJECT_ID"
export LOCATION="us-central1"
bash deploy_gcp.sh
```

<details>
<summary><b>🔘 Click to see what <code>deploy_gcp.sh</code> builds step-by-step in plain English</b></summary>
<br/>

1. **Creates 2 Model Armor Templates** (`block-unsafe-prompts` and `data-loss-prevention`) in `us-central1`.
2. **Creates a Global Cloud Armor Security Policy** (`agent-denial-of-wallet-policy`) with:
   - Rule `900`: Blocks `/chat` requests missing `X-Agent-ID` (`HTTP 403`).
   - Rule `1000`: Bans any `X-Agent-ID` exceeding `10 req/min` for `60s` (`rate-based-ban` &rarr; `HTTP 429`).
   - Rule `1100`: Throttles any `X-Agent-ID` exceeding `5 req/min` (`throttle` &rarr; `HTTP 429`).
3. **Deploys the Container to Cloud Run** (`denial-of-wallet-app`), scaling down to `0` instances when idle so it costs nothing while sitting unused, and locking ingress to `--ingress=internal-and-cloud-load-balancing` so nobody can bypass Cloud Armor.
4. **Creates a Global External Application Load Balancer** and attaches the Cloud Armor security policy to its backend service.

</details>

---

## Every File in This Repo (Plain-English Map)

| File | What It Does |
| :--- | :--- |
| **[app.py](app.py)** | Starts the web server and runs each chat message through Cloud Armor, Model Armor, and Google ADK in order. |
| **[templates/index.html](templates/index.html)** | The 3-column Google Cloud web interface, 1-click test chips, `Show Raw Output` viewer, and `Live Report` popup. |
| **[safety_guards.py](safety_guards.py)** | All security logic: live `google-cloud-modelarmor` client, live `google-adk` `InMemoryRunner`, Cloud Armor rules, and offline fallback. |
| **[deploy_gcp.sh](deploy_gcp.sh)** | Automated `gcloud` script that sets up Model Armor templates, Cloud Run, Global Load Balancer, and Cloud Armor on GCP. |
| **[Dockerfile](Dockerfile)** | Packages the Python app into a lightweight container image for Cloud Run. |
| **[requirements.txt](requirements.txt)** | Lists the 4 Python packages used (`requests`, `google-genai`, `google-cloud-modelarmor`, `google-adk`). |
| **[test_app.py](test_app.py)** | Automated `pytest` checks testing unsafe prompts, prompt injection, credit-card redaction, and runaway agent bans (`pytest -v`). |

---

## Run Automated Tests

```bash
pytest -v
```

<div align="center">
  <br/>
  <a href="#quickstart"><img src="assets/btn-quickstart.svg" alt="Quickstart" height="34" /></a>
  &nbsp;
  <a href="#how-it-works"><img src="assets/btn-how-it-works.svg" alt="How It Works" height="34" /></a>
  &nbsp;
  <a href="#deploy-gcp"><img src="assets/btn-deploy.svg" alt="Deploy on Google Cloud" height="34" /></a>
</div>
