AgentSphere — local hackathon MVP
=================================

WHAT'S INCLUDED
- Login / sign-up for local demo accounts
- First registered account becomes local admin; later accounts are regular users
- Recent conversations saved in agentsphere.db
- Copy transcript using the copy icon on the Markdown text block
- Download a shareable Markdown transcript
- Attach images and documents (up to 3 files, 5 MB each)
- Optional OpenAI Responses API connection
- Three distinct LLM role calls per message when AI is configured:
  EduPlanner -> EduResearcher -> EduReviewer
- Admin Console with agent profiles, security demonstrations, reputation and audit logs

RUN
1. Put app.py in your AgentSphere project folder.
2. Keep your existing agentsphere.db file in that same folder; it preserves existing agent reputation/audit data.
3. Activate your virtual environment in PowerShell:
   .\venv\Scripts\Activate.ps1
4. Install dependencies if required:
   python -m pip install -r requirements.txt
5. Run:
   streamlit run app.py

AI CONNECTION
The app is NOT connected to an AI model until an OpenAI API key is configured.
In the app, open the sidebar -> + AI settings -> OpenAI API key.
The key is held only in the current Streamlit session and is not written to agentsphere.db.
Default model: gpt-6-luna. The model name can be changed in AI settings if your API project has access to another model.

Alternatively, in PowerShell for the current terminal session:
   $env:OPENAI_API_KEY="YOUR_KEY_HERE"
   streamlit run app.py
Never commit an API key, .env file, or .streamlit/secrets.toml to GitHub.

IMPORTANT LIMITATIONS
- This is a local hackathon prototype, not production authentication. The first account created in a fresh database becomes admin. Do not deploy it publicly as-is.
- Chat history, account records, and agent data are stored locally in agentsphere.db. Back it up privately; do not commit it.
- AI mode makes three API requests per user message (Planner, Researcher, Reviewer), which can incur usage charges.
- Researcher provides model-based supporting knowledge; it does not perform live web research in this build.
- Image understanding works when AI is configured. PDF/DOCX extraction requires pypdf/python-docx; text, Markdown, CSV and JSON attachments are read directly. Scanned PDFs may not yield text.
- If no API key is configured, the app uses offline templates. Those templates are not generative AI.
- Security features are demonstrations for judging, not production-grade identity, account or abuse controls.
