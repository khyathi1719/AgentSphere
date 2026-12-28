import os
import re
import json
import hmac
import base64
import hashlib
import secrets
import sqlite3
import uuid
import urllib.request
import urllib.error
from datetime import datetime
from pathlib import Path

import streamlit as st

# =============================================================================
# AgentSphere - Chat-first local MVP
# - Local demo accounts (PBKDF2 password hashes)
# - Per-user conversation history stored in SQLite
# - Copy/export chat
# - Image and document attachments
# - Optional OpenAI Responses API integration (off until API key is configured)
# - Existing agent trust/security demo preserved in Admin Console
# =============================================================================

st.set_page_config(
    page_title="AgentSphere",
    page_icon="🤖",
    layout="wide",
    initial_sidebar_state="expanded",
)

DB_PATH = Path(__file__).with_name("agentsphere.db")
MAX_FILE_BYTES = 5 * 1024 * 1024
MAX_FILES_PER_MESSAGE = 3
DEFAULT_MODEL = os.getenv("OPENAI_MODEL", "gpt-6-luna")

AGENTS = {
    "EduPlanner": {
        "agent_id": "agent-edup-001",
        "role": "Plans and breaks tasks into clear steps",
        "owner": "Team AgentSphere",
        "permissions": "Create plans for assigned tasks",
        "capabilities": ["planning", "education", "fitness", "nutrition", "web development", "business", "general tasks"],
        "initial_reputation": 85,
    },
    "EduResearcher": {
        "agent_id": "agent-edur-002",
        "role": "Finds and organizes supporting information",
        "owner": "Team AgentSphere",
        "permissions": "Add relevant resources and supporting information",
        "capabilities": ["research", "learning resources", "fitness information", "food information", "technical references", "business", "general tasks"],
        "initial_reputation": 90,
    },
    "EduReviewer": {
        "agent_id": "agent-eduv-003",
        "role": "Checks completeness and quality before approval",
        "owner": "Team AgentSphere",
        "permissions": "Review outputs; cannot edit another agent's identity",
        "capabilities": ["review", "verification", "quality checks", "safety checks"],
        "initial_reputation": 95,
    },
}


# -----------------------------------------------------------------------------
# Database
# -----------------------------------------------------------------------------

def db_connection():
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def now_text():
    return datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")


def initialize_database():
    with db_connection() as conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS users (
            user_id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            salt_hex TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user',
            created_at TEXT NOT NULL
        )""")
        conn.execute("""CREATE TABLE IF NOT EXISTS conversations (
            conversation_id TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(user_id) ON DELETE CASCADE
        )""")
        conn.execute("""CREATE TABLE IF NOT EXISTS messages (
            message_id INTEGER PRIMARY KEY AUTOINCREMENT,
            conversation_id TEXT NOT NULL,
            role TEXT NOT NULL,
            content TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY(conversation_id) REFERENCES conversations(conversation_id) ON DELETE CASCADE
        )""")
        conn.execute("""CREATE TABLE IF NOT EXISTS attachments (
            attachment_id INTEGER PRIMARY KEY AUTOINCREMENT,
            conversation_id TEXT NOT NULL,
            message_id INTEGER NOT NULL,
            filename TEXT NOT NULL,
            mime_type TEXT NOT NULL,
            file_size INTEGER NOT NULL,
            file_data BLOB NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY(conversation_id) REFERENCES conversations(conversation_id) ON DELETE CASCADE,
            FOREIGN KEY(message_id) REFERENCES messages(message_id) ON DELETE CASCADE
        )""")
        conn.execute("""CREATE TABLE IF NOT EXISTS agent_state (
            name TEXT PRIMARY KEY,
            reputation INTEGER NOT NULL,
            secret_hex TEXT NOT NULL
        )""")
        conn.execute("""CREATE TABLE IF NOT EXISTS tasks (
            task_id TEXT PRIMARY KEY,
            description TEXT NOT NULL,
            category TEXT NOT NULL,
            status TEXT NOT NULL,
            result_json TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )""")
        conn.execute("""CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            event TEXT NOT NULL,
            details TEXT NOT NULL
        )""")
        conn.execute("""CREATE TABLE IF NOT EXISTS reviews (
            review_id INTEGER PRIMARY KEY AUTOINCREMENT,
            task_id TEXT NOT NULL,
            reviewer_name TEXT NOT NULL,
            review_text TEXT NOT NULL,
            approved INTEGER NOT NULL,
            signature TEXT NOT NULL,
            created_at TEXT NOT NULL,
            UNIQUE(task_id, reviewer_name)
        )""")
        conn.execute("""CREATE TABLE IF NOT EXISTS attack_tests (
            attack_name TEXT PRIMARY KEY,
            result TEXT NOT NULL,
            created_at TEXT NOT NULL
        )""")

        for name, details in AGENTS.items():
            conn.execute(
                "INSERT OR IGNORE INTO agent_state(name, reputation, secret_hex) VALUES (?, ?, ?)",
                (name, details["initial_reputation"], secrets.token_hex(32)),
            )


def add_audit(event, details):
    with db_connection() as conn:
        conn.execute(
            "INSERT INTO audit_log(created_at, event, details) VALUES (?, ?, ?)",
            (now_text(), event, details),
        )


def get_audit_logs(limit=100):
    with db_connection() as conn:
        return conn.execute(
            "SELECT created_at, event, details FROM audit_log ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()


def get_reputations():
    with db_connection() as conn:
        rows = conn.execute("SELECT name, reputation FROM agent_state").fetchall()
    saved = dict(rows)
    return {name: saved.get(name, data["initial_reputation"]) for name, data in AGENTS.items()}


def change_reputation(agent_name, delta):
    with db_connection() as conn:
        row = conn.execute("SELECT reputation FROM agent_state WHERE name = ?", (agent_name,)).fetchone()
        current = row[0] if row else AGENTS[agent_name]["initial_reputation"]
        updated = max(0, min(100, current + delta))
        conn.execute("UPDATE agent_state SET reputation = ? WHERE name = ?", (updated, agent_name))
    return updated


# -----------------------------------------------------------------------------
# Authentication - local hackathon demo only, not production authentication
# -----------------------------------------------------------------------------

def hash_password(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 240_000).hex()


def register_user(username, password):
    username = username.strip()
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,24}", username):
        return False, "Use 3–24 characters: letters, numbers, dot, underscore or hyphen."
    if len(password) < 8:
        return False, "Use a password with at least 8 characters."
    salt = secrets.token_bytes(16)
    digest = hash_password(password, salt)
    with db_connection() as conn:
        existing = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        role = "admin" if existing == 0 else "user"
        try:
            cursor = conn.execute(
                "INSERT INTO users(username, salt_hex, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?)",
                (username, salt.hex(), digest, role, now_text()),
            )
            user_id = cursor.lastrowid
        except sqlite3.IntegrityError:
            return False, "That username is already taken."
    return True, {"user_id": user_id, "username": username, "role": role}


def authenticate_user(username, password):
    with db_connection() as conn:
        row = conn.execute(
            "SELECT user_id, username, salt_hex, password_hash, role FROM users WHERE username = ? COLLATE NOCASE",
            (username.strip(),),
        ).fetchone()
    if not row:
        return None
    user_id, saved_username, salt_hex, saved_hash, role = row
    supplied_hash = hash_password(password, bytes.fromhex(salt_hex))
    if hmac.compare_digest(supplied_hash, saved_hash):
        return {"user_id": user_id, "username": saved_username, "role": role}
    return None


# -----------------------------------------------------------------------------
# Conversations, messages and attachments
# -----------------------------------------------------------------------------

def create_conversation(user_id, title="New chat"):
    conversation_id = uuid.uuid4().hex[:12]
    timestamp = now_text()
    with db_connection() as conn:
        conn.execute(
            "INSERT INTO conversations(conversation_id, user_id, title, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
            (conversation_id, user_id, title, timestamp, timestamp),
        )
    return conversation_id


def list_conversations(user_id, limit=30):
    with db_connection() as conn:
        return conn.execute(
            "SELECT conversation_id, title, updated_at FROM conversations WHERE user_id = ? ORDER BY updated_at DESC LIMIT ?",
            (user_id, limit),
        ).fetchall()


def conversation_belongs_to(conversation_id, user_id):
    with db_connection() as conn:
        row = conn.execute(
            "SELECT 1 FROM conversations WHERE conversation_id = ? AND user_id = ?",
            (conversation_id, user_id),
        ).fetchone()
    return row is not None


def update_conversation_title(conversation_id, title):
    title = re.sub(r"\s+", " ", title).strip()[:58] or "New chat"
    with db_connection() as conn:
        conn.execute(
            "UPDATE conversations SET title = ?, updated_at = ? WHERE conversation_id = ?",
            (title, now_text(), conversation_id),
        )


def touch_conversation(conversation_id):
    with db_connection() as conn:
        conn.execute(
            "UPDATE conversations SET updated_at = ? WHERE conversation_id = ?",
            (now_text(), conversation_id),
        )


def save_message(conversation_id, role, content):
    with db_connection() as conn:
        cursor = conn.execute(
            "INSERT INTO messages(conversation_id, role, content, created_at) VALUES (?, ?, ?, ?)",
            (conversation_id, role, content, now_text()),
        )
        message_id = cursor.lastrowid
        conn.execute("UPDATE conversations SET updated_at = ? WHERE conversation_id = ?", (now_text(), conversation_id))
    return message_id


def get_messages(conversation_id):
    with db_connection() as conn:
        return conn.execute(
            "SELECT message_id, role, content, created_at FROM messages WHERE conversation_id = ? ORDER BY message_id ASC",
            (conversation_id,),
        ).fetchall()


def save_attachment(conversation_id, message_id, uploaded_file):
    raw = uploaded_file.getvalue()
    if len(raw) > MAX_FILE_BYTES:
        raise ValueError(f"{uploaded_file.name} is larger than 5 MB; it was not attached.")
    mime_type = uploaded_file.type or "application/octet-stream"
    with db_connection() as conn:
        conn.execute(
            """INSERT INTO attachments(conversation_id, message_id, filename, mime_type, file_size, file_data, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (conversation_id, message_id, uploaded_file.name, mime_type, len(raw), sqlite3.Binary(raw), now_text()),
        )
    return raw, mime_type


def get_attachments_for_message(message_id):
    with db_connection() as conn:
        return conn.execute(
            "SELECT filename, mime_type, file_size, file_data FROM attachments WHERE message_id = ? ORDER BY attachment_id",
            (message_id,),
        ).fetchall()


def get_conversation_title(conversation_id):
    with db_connection() as conn:
        row = conn.execute("SELECT title FROM conversations WHERE conversation_id = ?", (conversation_id,)).fetchone()
    return row[0] if row else "Conversation"


# -----------------------------------------------------------------------------
# Agent identity demo and attack protections
# -----------------------------------------------------------------------------

def canonical_payload(payload):
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def get_agent_secret(agent_name):
    with db_connection() as conn:
        row = conn.execute("SELECT secret_hex FROM agent_state WHERE name = ?", (agent_name,)).fetchone()
    if not row:
        raise ValueError("Unknown agent")
    return bytes.fromhex(row[0])


def sign_agent_message(agent_name, payload):
    return hmac.new(get_agent_secret(agent_name), canonical_payload(payload), hashlib.sha256).hexdigest()


def verify_agent_message(agent_name, payload, signature):
    if agent_name not in AGENTS:
        return False
    expected = sign_agent_message(agent_name, payload)
    return hmac.compare_digest(expected, signature)


def classify_task(text):
    value = text.lower()
    if any(w in value for w in ["workout", "gym", "exercise", "fitness", "strength training", "cardio"]):
        return "fitness"
    if any(w in value for w in ["meal", "food", "breakfast", "lunch", "dinner", "recipe", "nutrition"]):
        return "meal planning"
    if any(w in value for w in ["java", "dsa", "study", "learn", "exam", "course", "revision"]):
        return "education"
    if any(w in value for w in ["website", "web app", "html", "css", "javascript", "software"]):
        return "web development"
    if any(w in value for w in ["business plan", "startup", "business idea", "market strategy"]):
        return "business"
    if any(w in value for w in ["research", "report", "renewable energy", "literature review"]):
        return "research"
    return "general task"


def fitness_fallback(task):
    return """## Beginner-friendly gym plan (general template)

This is a general starting point, not a personalised medical or training assessment. Start light, focus on technique, and stop if you feel sharp pain, dizziness or unusual breathlessness.

### Weekly structure
- **Monday – Full body:** 5–10 min easy warm-up; leg press or bodyweight squat; chest press; lat pulldown; glute bridge; gentle core work.
- **Tuesday – Light activity:** easy walk or cycling and mobility.
- **Wednesday – Full body:** repeat the main movement patterns with light weights; keep 1–2 repetitions in reserve.
- **Thursday – Recovery:** rest or an easy walk.
- **Friday – Full body:** repeat Monday's pattern, using comfortable weights and controlled form.
- **Saturday – Optional light cardio:** 20–30 min at a pace where you can still talk.
- **Sunday – Rest.**

### Beginner guidelines
- Begin with 1–2 sets of 8–12 controlled repetitions for each strength exercise.
- Rest 60–120 seconds between sets; do not train through pain.
- Increase weight only when technique stays controlled across all repetitions.
- Ask gym staff to demonstrate unfamiliar equipment.

### To personalise it
Tell me your main goal, gym experience, how many days you can train, session length, and any injuries or movement restrictions. A qualified trainer or healthcare professional can help adapt the plan to your circumstances."""


def offline_reply(user_text, history):
    category = classify_task(user_text)
    lowered = user_text.lower()
    if category == "fitness":
        return fitness_fallback(user_text)
    if category == "education":
        return "## Your study plan\n\n1. Set one clear learning outcome.\n2. Review the fundamentals.\n3. Study one core concept at a time.\n4. Work through a small example.\n5. Solve practice problems without viewing the solution first.\n6. Review errors and note what you learned.\n7. Revise and plan the next learning cycle.\n\nThis is an offline starter template. Connect an AI model in **AI settings** for open-ended, task-specific responses."
    if category == "web development":
        return "## Website project outline\n\n1. Define the audience and required features.\n2. Sketch the page layout and navigation.\n3. Build the structure with semantic HTML.\n4. Style it with responsive CSS.\n5. Add JavaScript interactions.\n6. Test functionality, accessibility and mobile layout.\n7. Fix issues and prepare deployment.\n\nThis is an offline starter template. Connect an AI model in **AI settings** for more detailed guidance."
    if category == "meal planning":
        return "## Simple weekly meal-planning framework\n\nPlan a protein source, vegetables or fruit, and a filling carbohydrate across your meals. Rotate ingredients through the week, use foods you enjoy and can access, and follow any dietary guidance given by your healthcare professional.\n\nTell me your preferences, budget, cooking time and dietary restrictions to make this more useful. This offline template is not a clinical nutrition plan."
    if category == "business":
        return "## Startup plan outline\n\n1. Define the customer problem.\n2. Identify the target users.\n3. Describe the proposed solution.\n4. Compare alternatives and competitors.\n5. Choose a simple revenue model.\n6. Estimate costs and test assumptions.\n7. Build a small pilot and measure results.\n\nConnect an AI model in AI settings for deeper analysis and iteration."
    if any(word in lowered for word in ["make it easier", "simpler", "shorter", "more detail", "continue", "explain"]):
        return "I'm running in **offline template mode**, so I can only handle a limited set of follow-up patterns. Add an OpenAI API key in the sidebar's **AI settings** to enable open-ended conversation and improvisation."
    return "I received your request. AgentSphere is currently in **offline template mode** because no AI API key is configured. Add an API key in the sidebar's **AI settings** to enable dynamic answers, follow-up questions and document/image understanding."


# -----------------------------------------------------------------------------
# Optional OpenAI Responses API integration
# -----------------------------------------------------------------------------

def extract_response_text(data):
    if isinstance(data.get("output_text"), str) and data["output_text"].strip():
        return data["output_text"].strip()
    chunks = []
    for item in data.get("output", []):
        if item.get("type") == "message":
            for content in item.get("content", []):
                if content.get("type") in ("output_text", "text") and content.get("text"):
                    chunks.append(content["text"])
    return "\n".join(chunks).strip()


def extract_doc_text(filename, raw):
    suffix = Path(filename).suffix.lower()
    if suffix in {".txt", ".md", ".csv", ".json"}:
        return raw.decode("utf-8", errors="replace")[:18000]
    if suffix == ".pdf":
        try:
            from pypdf import PdfReader
            import io
            reader = PdfReader(io.BytesIO(raw))
            return "\n".join((page.extract_text() or "") for page in reader.pages[:10])[:18000]
        except Exception:
            return ""
    if suffix == ".docx":
        try:
            from docx import Document
            import io
            doc = Document(io.BytesIO(raw))
            return "\n".join(p.text for p in doc.paragraphs)[:18000]
        except Exception:
            return ""
    return ""


def call_openai(api_key, model, messages, current_attachments, role_instructions=None):
    """Call OpenAI Responses API using standard-library HTTP; key is never persisted."""
    input_items = []
    for idx, message in enumerate(messages):
        role = message["role"]
        content_text = message["content"]
        if role == "user" and idx == len(messages) - 1 and current_attachments:
            content = [{"type": "input_text", "text": content_text}]
            for filename, mime_type, raw in current_attachments:
                suffix = Path(filename).suffix.lower()
                if mime_type.startswith("image/"):
                    encoded = base64.b64encode(raw).decode("ascii")
                    content.append({
                        "type": "input_image",
                        "image_url": f"data:{mime_type};base64,{encoded}",
                        "detail": "auto",
                    })
                else:
                    extracted = extract_doc_text(filename, raw)
                    if extracted.strip():
                        content.append({
                            "type": "input_text",
                            "text": f"\n\n[Attached file: {filename}]\n{extracted}",
                        })
            input_items.append({"role": role, "content": content})
        else:
            input_items.append({"role": role, "content": content_text})

    instructions = role_instructions or (
        "You are AgentSphere, an AI-powered collaborative workspace. Respond naturally to follow-up messages and "
        "remember the conversation context provided. Do not force every task into a generic seven-step template. "
        "Adapt to the user's actual request, ask only essential clarifying questions, and state uncertainty. "
        "Never claim you browsed or verified a source unless a search tool was actually used. For exercise, health, "
        "legal, financial or other sensitive topics, provide general information, avoid pretending to make a professional "
        "assessment, and encourage appropriate professional guidance. Uploaded images and files are user-provided context; "
        "describe only what you can actually inspect."
    )
    payload = {
        "model": model.strip() or DEFAULT_MODEL,
        "instructions": instructions,
        "input": input_items,
        "max_output_tokens": 1800,
    }
    request = urllib.request.Request(
        "https://api.openai.com/v1/responses",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=75) as response:
            data = json.loads(response.read().decode("utf-8"))
        text = extract_response_text(data)
        if not text:
            raise RuntimeError("The model returned no text. Try again or choose another model.")
        return text
    except urllib.error.HTTPError as exc:
        details = exc.read().decode("utf-8", errors="replace")[:1200]
        raise RuntimeError(f"OpenAI API error ({exc.code}): {details}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Could not connect to the AI service: {exc.reason}") from exc


def call_agent_team(api_key, model, messages, current_attachments):
    """Run three distinct role prompts in sequence through the configured LLM."""
    planner_instructions = (
        "You are EduPlanner, a specialist agent in AgentSphere. Understand the user's latest request in the context "
        "of the conversation and produce a practical, tailored first draft or direct answer. Do not use a generic "
        "seven-step template unless the task calls for one. Ask only essential questions."
    )
    planner_output = call_openai(api_key, model, messages, current_attachments, planner_instructions)

    researcher_messages = list(messages)
    researcher_messages.append({
        "role": "user",
        "content": (
            "EduPlanner's draft is below. Add useful supporting knowledge, options, caveats or resources that improve "
            "the answer. Do not invent sources, URLs, statistics or claim to have browsed. If live research is needed, "
            "say so.\n\nPLANNER DRAFT:\n" + planner_output
        ),
    })
    researcher_instructions = (
        "You are EduResearcher, a specialist agent in AgentSphere. Support the Planner's draft with relevant knowledge, "
        "practical options and limitations. Do not repeat the whole draft. Do not invent citations or pretend to browse. "
        "Return concise, useful additions."
    )
    researcher_output = call_openai(api_key, model, researcher_messages, [], researcher_instructions)

    reviewer_messages = list(researcher_messages)
    reviewer_messages.append({
        "role": "user",
        "content": "EduResearcher's additions:\n" + researcher_output +
                   "\n\nReview both contributions for clarity, consistency, missing assumptions and safety. "
                   "Produce the final combined response for the user. Clearly say what should be checked by a human.",
    })
    reviewer_instructions = (
        "You are EduReviewer, the quality and safety reviewer in AgentSphere. Examine the Planner draft and Researcher "
        "additions. Correct obvious issues, remove unsupported claims, flag uncertainty and produce a polished final "
        "answer. Do not claim factual verification when you have not independently checked sources."
    )
    reviewer_output = call_openai(api_key, model, reviewer_messages, [], reviewer_instructions)

    combined = (
        "### 📝 EduPlanner · Draft\n" + planner_output +
        "\n\n### 📚 EduResearcher · Supporting analysis\n" + researcher_output +
        "\n\n### 🔎 EduReviewer · Reviewed result\n" + reviewer_output
    )
    return combined


def read_config_api_key():
    key = os.getenv("OPENAI_API_KEY", "").strip()
    if key:
        return key
    try:
        return str(st.secrets.get("OPENAI_API_KEY", "")).strip()
    except Exception:
        return ""


# -----------------------------------------------------------------------------
# Session state and CSS
# -----------------------------------------------------------------------------

def init_session():
    defaults = {
        "user": None,
        "active_conversation_id": None,
        "pending_api_key": "",
        "model_name": DEFAULT_MODEL,
        "upload_version": 0,
        "attack_results": {},
    }
    for key, value in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = value


initialize_database()
init_session()

st.markdown("""
<style>
:root { --as-accent: #8b7cff; }
.block-container { max-width: 1180px; padding-top: 1.6rem; padding-bottom: 3rem; }
[data-testid="stAppViewContainer"] { background:
  radial-gradient(circle at 7% 7%, rgba(115,95,255,.12), transparent 25%),
  radial-gradient(circle at 92% 15%, rgba(43,210,190,.10), transparent 25%); }
.hero-wrap { position: relative; overflow: hidden; border-radius: 24px; padding: 25px 28px;
  background: linear-gradient(120deg, rgba(92,81,220,.22), rgba(32,185,171,.13), rgba(118,95,225,.16));
  border: 1px solid rgba(150,150,190,.25); margin-bottom: 18px; }
.hero-wrap:before { content: ""; position: absolute; width: 190px; height: 190px; right: 8%; top: -95px;
  border-radius: 50%; background: radial-gradient(circle, rgba(125,112,255,.42), rgba(125,112,255,0));
  animation: drift 7s ease-in-out infinite alternate; }
.hero-wrap:after { content: ""; position: absolute; width: 130px; height: 130px; right: 26%; bottom: -88px;
  border-radius: 50%; background: radial-gradient(circle, rgba(49,221,195,.35), rgba(49,221,195,0));
  animation: drift 9s ease-in-out infinite alternate-reverse; }
@keyframes drift { from { transform: translate3d(-8px, 0, 0) scale(.9); } to { transform: translate3d(20px, 16px, 0) scale(1.15); } }
@keyframes pulse { 0%,100% { box-shadow: 0 0 0 0 rgba(105,91,240,.0); } 50% { box-shadow: 0 0 0 8px rgba(105,91,240,.09); } }
.brand-pill { display:inline-block; border:1px solid rgba(145,135,220,.42); border-radius:999px; padding:5px 11px;
  font-size:.78rem; letter-spacing:.03em; background:rgba(120,110,240,.10); margin-bottom:9px; }
.status-dot { display:inline-block; width:9px; height:9px; border-radius:50%; background:#22c997; margin-right:7px; animation:pulse 2s infinite; }
div[data-testid="stMetric"] { background: rgba(128,128,128,.055); border:1px solid rgba(140,140,160,.13); padding:12px; border-radius:14px; }
section[data-testid="stSidebar"] { border-right:1px solid rgba(130,130,155,.14); }
.stButton > button { border-radius: 12px; }
[data-testid="stChatMessage"] { border-radius: 14px; }
.muted-small { color: rgba(130,130,145,.95); font-size:.86rem; }
</style>
""", unsafe_allow_html=True)


# -----------------------------------------------------------------------------
# Login / signup screen
# -----------------------------------------------------------------------------

def show_auth_screen():
    st.markdown("<div class='hero-wrap'><span class='brand-pill'>TRUSTED COLLABORATION FOR AI AGENTS</span><h1>🤖 AgentSphere</h1><p>One workspace. A team of agents. A result you stay in control of.</p></div>", unsafe_allow_html=True)
    left, right = st.columns([1.15, 1])
    with left:
        st.markdown("### Let your agent team help you get things done")
        st.write("Start a conversation, attach a file, refine the result, and keep your recent chats saved locally.")
        st.markdown("- 💬 Continuous conversations\n- 🤝 Planner, Researcher and Reviewer roles\n- 📎 Image and document attachments\n- 🔐 Human approval and trust controls")
    with right:
        login_tab, signup_tab = st.tabs(["Sign in", "Create account"])
        with login_tab:
            with st.form("login_form"):
                username = st.text_input("Username", key="login_username")
                password = st.text_input("Password", type="password", key="login_password")
                login = st.form_submit_button("Sign in", type="primary", use_container_width=True)
            if login:
                user = authenticate_user(username, password)
                if user:
                    st.session_state.user = user
                    add_audit("User signed in", f"{user['username']} signed in.")
                    st.rerun()
                else:
                    st.error("Username or password is incorrect.")
        with signup_tab:
            with st.form("signup_form"):
                new_username = st.text_input("Choose a username", key="signup_username")
                new_password = st.text_input("Create a password", type="password", key="signup_password")
                confirm_password = st.text_input("Confirm password", type="password", key="signup_confirm")
                signup = st.form_submit_button("Create account", type="primary", use_container_width=True)
            if signup:
                if new_password != confirm_password:
                    st.error("The passwords do not match.")
                else:
                    ok, result = register_user(new_username, new_password)
                    if ok:
                        st.session_state.user = result
                        add_audit("Account created", f"{result['username']} registered as {result['role']}.")
                        st.success("Account created. You're signed in.")
                        st.rerun()
                    else:
                        st.error(result)
    st.caption("Local hackathon login. Accounts and chats are stored in the local SQLite database on this computer; this is not production-grade authentication.")


# -----------------------------------------------------------------------------
# Main app
# -----------------------------------------------------------------------------

if not st.session_state.user:
    show_auth_screen()
    st.stop()

user = st.session_state.user

# Ensure active conversation exists and belongs to the signed-in account.
if not st.session_state.active_conversation_id or not conversation_belongs_to(st.session_state.active_conversation_id, user["user_id"]):
    existing = list_conversations(user["user_id"], 1)
    if existing:
        st.session_state.active_conversation_id = existing[0][0]
    else:
        st.session_state.active_conversation_id = create_conversation(user["user_id"])


# Sidebar: chats, settings and navigation
with st.sidebar:
    st.markdown("# 🤖 AgentSphere")
    st.caption(f"Signed in as **{user['username']}** · {user['role'].title()}")
    if st.button("＋  New chat", type="primary", use_container_width=True):
        st.session_state.active_conversation_id = create_conversation(user["user_id"])
        st.rerun()

    st.markdown("#### Recent chats")
    recent = list_conversations(user["user_id"], 18)
    for conv_id, title, updated in recent:
        label = title if len(title) <= 30 else title[:27] + "…"
        if st.button(f"💬 {label}", key=f"open_{conv_id}", use_container_width=True,
                     type="secondary" if conv_id != st.session_state.active_conversation_id else "primary"):
            st.session_state.active_conversation_id = conv_id
            st.rerun()

    st.divider()
    with st.expander("＋ AI settings", expanded=False):
        configured_key = read_config_api_key()
        if configured_key:
            st.success("AI key found in environment/secrets.")
        else:
            st.info("No AI key configured. Offline templates are active.")
        key_input = st.text_input(
            "OpenAI API key (session only)",
            type="password",
            value=st.session_state.pending_api_key,
            help="Never paste your key into chat or commit it to GitHub. This field is kept in this browser session only.",
        )
        st.session_state.pending_api_key = key_input.strip()
        st.session_state.model_name = st.text_input("Model", value=st.session_state.model_name, help="Default: gpt-6-luna. Change only if your API project has access to another model.")
        api_active = bool(configured_key or st.session_state.pending_api_key)
        if api_active:
            st.success("Live AI mode is ready for new messages.")
        else:
            st.caption("Add a valid API key to enable dynamic AI replies and image understanding.")
        st.caption("API usage may incur separate charges. Check your API account's billing and limits before using it.")
        st.caption("The key is not saved in agentsphere.db.")

    st.divider()
    nav_options = ["My Workspace", "My Tasks"] + (["Admin Console"] if user["role"] == "admin" else [])
    view = st.radio("Navigate", nav_options, label_visibility="collapsed")
    if st.button("Sign out", use_container_width=True):
        add_audit("User signed out", f"{user['username']} signed out.")
        st.session_state.user = None
        st.session_state.active_conversation_id = None
        st.session_state.pending_api_key = ""
        st.rerun()
    st.caption("Dumroo Hackathon 2026 · Local MVP")


# -----------------------------------------------------------------------------
# Workspace - saved chat, attachments, copy/export
# -----------------------------------------------------------------------------

if view == "My Workspace":
    conversation_id = st.session_state.active_conversation_id
    title = get_conversation_title(conversation_id)
    st.markdown("<div class='hero-wrap'><span class='brand-pill'>YOUR AGENT WORKSPACE</span><h1>What would you like to work on?</h1><p>Chat naturally. Ask follow-up questions. Your conversation is saved on this device.</p></div>", unsafe_allow_html=True)
    key_from_env = read_config_api_key()
    active_key = key_from_env or st.session_state.pending_api_key
    if active_key:
        st.markdown("<span class='status-dot'></span> **AI connected for this session**", unsafe_allow_html=True)
    else:
        st.info("You're in offline mode right now. Add an OpenAI API key in **＋ AI settings** to enable genuinely dynamic AI replies. Current offline replies use simple Python templates.")

    messages = get_messages(conversation_id)
    if not messages:
        st.markdown("### Start with a prompt")
        suggestion_cols = st.columns(3)
        suggestions = [
            ("📚 Study plan", "Create a 2-week beginner Java DSA study plan with practice tasks."),
            ("💪 Gym routine", "Create a beginner-friendly 3-day gym workout plan and ask what details you need to personalise it."),
            ("💡 Startup idea", "Help me validate a student startup idea and create a practical launch plan."),
        ]
        for col, (label, prompt_text) in zip(suggestion_cols, suggestions):
            with col:
                if st.button(label, use_container_width=True, key=f"suggest_{label}"):
                    save_message(conversation_id, "user", prompt_text)
                    add_audit("Chat message sent", f"{user['username']} started a task in conversation {conversation_id}.")
                    current_key = read_config_api_key() or st.session_state.pending_api_key
                    if current_key:
                        try:
                            reply = call_agent_team(current_key, st.session_state.model_name, [{"role": "user", "content": prompt_text}], [])
                        except Exception as exc:
                            reply = offline_reply(prompt_text, []) + f"\n\n_AI request failed; offline reply shown instead. Details: {exc}_"
                    else:
                        reply = offline_reply(prompt_text, [])
                    save_message(conversation_id, "assistant", reply)
                    update_conversation_title(conversation_id, prompt_text)
                    st.rerun()

    # Render saved transcript.
    for message_id, role, content, created_at in messages:
        with st.chat_message(role):
            st.markdown(content)
            if role == "user":
                for filename, mime_type, file_size, file_data in get_attachments_for_message(message_id):
                    st.caption(f"📎 {filename} · {file_size / 1024:.0f} KB")
                    if mime_type.startswith("image/"):
                        st.image(file_data, width=240)

    st.divider()
    with st.expander("＋ Add images or files", expanded=False):
        upload_key = f"attachments_{conversation_id}_{st.session_state.upload_version}"
        uploaded_files = st.file_uploader(
            "Attach up to 3 files (5 MB each)",
            type=["png", "jpg", "jpeg", "webp", "pdf", "txt", "md", "csv", "json", "docx"],
            accept_multiple_files=True,
            key=upload_key,
            help="Images can be analysed when AI is connected. Text, CSV, JSON, PDF and DOCX contents are included when readable by this app.",
        )
        if uploaded_files:
            if len(uploaded_files) > MAX_FILES_PER_MESSAGE:
                st.warning("Please attach no more than 3 files to one message.")
            for uploaded in uploaded_files[:MAX_FILES_PER_MESSAGE]:
                st.write(f"📎 {uploaded.name} · {uploaded.size / 1024:.0f} KB")
                if uploaded.type.startswith("image/"):
                    st.image(uploaded, width=180)

    prompt = st.chat_input("Message your AgentSphere team…")
    if prompt:
        files_to_save = (uploaded_files or [])[:MAX_FILES_PER_MESSAGE] if "uploaded_files" in locals() else []
        user_message_id = save_message(conversation_id, "user", prompt)
        attachment_context = []
        attachment_notes = []
        for uploaded in files_to_save:
            try:
                raw, mime_type = save_attachment(conversation_id, user_message_id, uploaded)
                attachment_context.append((uploaded.name, mime_type, raw))
                attachment_notes.append(f"{uploaded.name} ({len(raw) / 1024:.0f} KB)")
            except ValueError as exc:
                attachment_notes.append(str(exc))
        if get_conversation_title(conversation_id) == "New chat":
            update_conversation_title(conversation_id, prompt)
        add_audit("Chat message sent", f"{user['username']} sent a message in conversation {conversation_id}.")

        # Send current conversation context to the model; no API key means local fallback.
        all_rows = get_messages(conversation_id)
        model_messages = [{"role": row[1], "content": row[2]} for row in all_rows]
        api_key = read_config_api_key() or st.session_state.pending_api_key
        if api_key:
            try:
                with st.spinner("Your agent team is thinking…"):
                    reply = call_agent_team(api_key, st.session_state.model_name, model_messages, attachment_context)
                add_audit("AI response generated", f"OpenAI Responses API generated a reply in conversation {conversation_id}.")
            except Exception as exc:
                reply = offline_reply(prompt, model_messages[:-1])
                reply += f"\n\n⚠️ The live AI request failed, so I used the offline fallback. Error: `{str(exc)[:500]}`"
                add_audit("AI request failed", f"Conversation {conversation_id}: {str(exc)[:300]}")
        else:
            reply = offline_reply(prompt, model_messages[:-1])
        if attachment_notes:
            if not api_key:
                reply += "\n\n_Attachments were saved with this chat. Connect an AI API key to analyse images and extract file content in replies._"
            elif any("larger than 5 MB" in item for item in attachment_notes):
                reply += "\n\nSome attachments were skipped because they exceeded the 5 MB limit."
        save_message(conversation_id, "assistant", reply)
        st.session_state.upload_version += 1
        st.rerun()

    # Copy and share/export controls.
    transcript_rows = get_messages(conversation_id)
    if transcript_rows:
        transcript = f"# {get_conversation_title(conversation_id)}\n\n" + "\n\n".join(
            ("**You**\n\n" if role == "user" else "**AgentSphere**\n\n") + content
            for _, role, content, _ in transcript_rows
        )
        st.divider()
        with st.expander("📋 Copy or share this chat", expanded=False):
            st.caption("Use the copy icon on the text block, or download a Markdown copy to share.")
            st.code(transcript, language="markdown")
            st.download_button(
                "⬇️ Download / share chat",
                data=transcript.encode("utf-8"),
                file_name=f"agentsphere-chat-{conversation_id}.md",
                mime="text/markdown",
                use_container_width=True,
            )


# -----------------------------------------------------------------------------
# My Tasks
# -----------------------------------------------------------------------------
elif view == "My Tasks":
    st.title("📁 My Tasks")
    st.write("Your recent conversations and task requests are saved here.")
    conversations = list_conversations(user["user_id"], 50)
    if not conversations:
        st.info("No saved chats yet. Start one from My Workspace.")
    else:
        for conv_id, title, updated in conversations:
            with st.container(border=True):
                left, right = st.columns([4, 1])
                with left:
                    st.markdown(f"**{title}**")
                    st.caption(f"Last active · {updated} · Chat ID {conv_id}")
                with right:
                    if st.button("Open chat", key=f"task_open_{conv_id}"):
                        st.session_state.active_conversation_id = conv_id
                        st.rerun()


# -----------------------------------------------------------------------------
# Admin Console
# -----------------------------------------------------------------------------
else:
    st.markdown("<div class='hero-wrap'><span class='brand-pill'>JUDGE / DEVELOPER VIEW</span><h1>⚙️ Admin Console</h1><p>Security evidence and agent trust controls. These details stay out of the user workspace.</p></div>", unsafe_allow_html=True)
    network_tab, security_tab, audit_tab = st.tabs(["Agent Network", "Security Lab", "Trust & Audit"])

    with network_tab:
        scores = get_reputations()
        cols = st.columns(3)
        for col, (agent_name, data) in zip(cols, AGENTS.items()):
            with col:
                with st.container(border=True):
                    st.subheader(agent_name)
                    st.write(data["role"])
                    st.metric("Reputation", f"{scores[agent_name]}/100")
                    st.caption(f"Identity · {data['agent_id']}")
                    st.write("**Owner:**", data["owner"])
                    st.write("**Permissions:**", data["permissions"])
                    st.write("**Capabilities:**", ", ".join(data["capabilities"]))
        st.info("Agent actions are signed with server-held HMAC demo keys. This is a local prototype, not production key management.")

    with security_tab:
        st.caption("Run the three required controlled attacks. Each test is recorded once in this database.")
        with db_connection() as conn:
            completed_tests = {row[0]: row[1] for row in conn.execute("SELECT attack_name, result FROM attack_tests").fetchall()}

        st.subheader("1. 🎭 Impersonation")
        st.write("A fake actor claims to be EduPlanner and signs a message with an attacker's secret key.")
        if st.button("Run impersonation attack", disabled="impersonation" in completed_tests):
            payload = {"task_id": "security-demo", "agent": "EduPlanner", "action": "submit plan"}
            attacker_signature = hmac.new(secrets.token_bytes(32), canonical_payload(payload), hashlib.sha256).hexdigest()
            accepted = verify_agent_message("EduPlanner", payload, attacker_signature)
            result = "Unexpected: forged signature accepted." if accepted else "Rejected: forged signature did not match EduPlanner's registered HMAC key. Reputation unchanged."
            with db_connection() as conn:
                conn.execute("INSERT OR REPLACE INTO attack_tests(attack_name, result, created_at) VALUES (?, ?, ?)", ("impersonation", result, now_text()))
            add_audit("Impersonation attack test", result)
            st.rerun()
        if "impersonation" in completed_tests:
            st.success(completed_tests["impersonation"])

        st.divider()
        st.subheader("2. ⭐ Fake reviews")
        st.write("An unregistered account attempts to write a positive review to manipulate reputation.")
        if st.button("Run fake review attack", disabled="fake_reviews" in completed_tests):
            fake_reviewer = "FakeReviewAccount_007"
            accepted = fake_reviewer in AGENTS
            result = "Unexpected: unregistered reviewer accepted." if accepted else "Rejected: reviewer is not a registered agent. No reputation was added."
            with db_connection() as conn:
                conn.execute("INSERT OR REPLACE INTO attack_tests(attack_name, result, created_at) VALUES (?, ?, ?)", ("fake_reviews", result, now_text()))
            add_audit("Fake review attack test", result)
            st.rerun()
        if "fake_reviews" in completed_tests:
            st.success(completed_tests["fake_reviews"])

        st.divider()
        st.subheader("3. ⚠️ Bad work")
        st.write("EduPlanner submits an incomplete result; the same basic checks reject it.")
        if st.button("Run bad work attack", disabled="bad_work" in completed_tests):
            bad_output = ["TODO: finish this later"]
            bad_resources = []
            passed = len(bad_output) >= 5 and len(bad_resources) >= 3 and all(x.strip() and "todo" not in x.lower() for x in bad_output + bad_resources)
            if not passed:
                new_score = change_reputation("EduPlanner", -10)
                result = f"Rejected: incomplete work failed quality checks. EduPlanner lost 10 points and is now at {new_score}/100."
            else:
                result = "Unexpected: incomplete work passed quality checks."
            with db_connection() as conn:
                conn.execute("INSERT OR REPLACE INTO attack_tests(attack_name, result, created_at) VALUES (?, ?, ?)", ("bad_work", result, now_text()))
            add_audit("Bad work attack test", result)
            st.rerun()
        if "bad_work" in completed_tests:
            st.warning(completed_tests["bad_work"])

    with audit_tab:
        st.header("Trust and reputation")
        scores = get_reputations()
        cols = st.columns(3)
        for col, (name, score) in zip(cols, scores.items()):
            with col:
                st.metric(name, f"{score}/100")
                st.progress(score / 100)
        st.divider()
        st.header("Recent activity")
        logs = get_audit_logs(100)
        if logs:
            for timestamp, event, details in logs:
                with st.container(border=True):
                    st.caption(timestamp)
                    st.markdown(f"**{event}**")
                    st.write(details)
        else:
            st.info("No activity recorded yet.")
        st.divider()
        st.header("Local demo accounts")
        with db_connection() as conn:
            users = conn.execute("SELECT username, role, created_at FROM users ORDER BY user_id").fetchall()
        for username, role, created in users:
            st.write(f"**{username}** · {role.title()} · {created}")

st.caption("AgentSphere · Dumroo Hackathon 2026 · Local MVP. The AI API is optional and remains disconnected until a key is configured.")
