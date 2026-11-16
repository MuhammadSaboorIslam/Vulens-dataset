# Vulens

Information Security course project (Application and Web Security)

Muhammad Saboor Islam (23L-3028)
Hasnat Akbar (19L-2835)

## Introduction

Vulens is a small web app that checks whether a saved webpage looks like a phishing page and explains why.

Phishing pages copy real login pages to steal passwords. Most tools just say "safe" or "unsafe" without telling you the reason. Vulens looks at the page's URL, HTML and text, gives it a risk score, and shows which signs pushed the score up (for example, a password form sending data to a different domain).

## Main features

- Upload and label pages: upload saved HTML pages or a small dataset, and mark them as phishing or safe.
- Feature extraction: safely reads the URL and HTML (no scripts are run) and pulls out things like suspicious URL patterns, hidden forms, password fields and urgent words.
- Rules: a rule checker (e.g. IP address in URL, form posting to another site).
- ML model: a random forest classifier trained on the extracted features to give a risk score.
- Explanation panel: shows the score and the top reasons behind it.
- Feedback and export: mark a result as right or wrong, and export a clean report.
- User roles: an admin who changes settings and sees logs, an analyst who checks pages, and a viewer who can only see results.
- Browser extension: a simple Chrome extension that sends the current page's URL and HTML to the local Vulens app and shows the risk score and reasons in a popup.

## How it works

1. The user logs in and uploads a saved webpage.
2. The app checks the file (type, size) and rejects anything invalid.
3. Features are extracted from the URL, HTML and text.
4. The rules and the ML model each give a result, combined into one risk score.
5. The result page shows the score, the reasons, and a suggested action.
6. The result is saved in history and can be exported as a report. Every important action is logged.

## Tools and technologies

- Backend: Python with FastAPI
- ML: scikit-learn
- HTML parsing: BeautifulSoup
- Database: SQLite
- Frontend: HTML, CSS and JavaScript

## Security of the app

Since this is a security project, the app itself should also be safe:

- Passwords stored as hashes, and sessions that expire.
- Role checks done on the server, not just hidden buttons.
- Uploaded HTML is only parsed, never opened or run.
- File type and size limits on uploads.
- Parameterized database queries to stop SQL injection.
- Simple error messages with no stack traces.
- Logs for logins, uploads, results, exports and setting changes, with no passwords in them.

## How to run

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt

python scripts/create_user.py --demo     # creates admin, analyst and viewer, prints the passwords once
uvicorn app.main:app --reload
```

Then open http://127.0.0.1:8000

For the extension, open `chrome://extensions`, turn on developer mode and load the `extension` folder.

## Testing

```bash
pip install -r requirements-dev.txt
python -m playwright install chromium
pytest -q
```

The model is tested on safe pages and real phishing samples, and the results (precision, recall, F1, false positives and speed) are saved in the `reports` folder. `scripts/evaluate.py` runs the evaluation again.

## Folders

```
app/        API, login, roles, logs
engine/     feature extraction, rules, ML model
frontend/   web pages
extension/  Chrome extension
scripts/    training, evaluation and data scripts
tests/      automated tests
reports/    evaluation results
models/     trained model
```
