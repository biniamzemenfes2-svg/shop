# Gebeya Shop: Secure E-Commerce System (Group 9)
Academic prototype with simulated checkout. Use fictional data only.

## Run
    python -m venv .venv
    source .venv/bin/activate        # Windows: .venv\Scripts\activate
    pip install -r requirements.txt
    flask --app app init-db      # creates the tables from models.py (SQLAlchemy)
    flask --app app create-admin admin@example.test
    flask --app app run

Open http://127.0.0.1:5000. Do not use --debug during the demonstration.
Set SECRET_KEY to keep sessions across restarts. Set HTTPS=1 when served over HTTPS.

## Test
    python -m pytest -v | tee test_results.txt

## Known limitations (for Chapter 5)
- Registration refuses an existing email, which reveals that the account exists.
- Rate limiting is per IP address and email, so changing address bypasses it; registration is limited per IP address only.
- The cart is stored in a signed cookie: the user can read it (no prices are trusted from it).
- Local HTTP: the Secure cookie flag is off unless HTTPS=1.
- No multi-factor login or password reset. The audit log is not tamper-proof.
