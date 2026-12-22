# Gebeya Shop: Secure E-Commerce System (Group 9)
Academic prototype with simulated checkout. Use fictional data only.

## Features
- Register, log in and log out
- Product list and shopping cart
- Simulated checkout and order history
- Admin page for managing products

## Security controls
- Passwords are stored as hashes, not plain text
- Parameterized SQL queries to prevent SQL injection
- CSRF tokens on POST requests
- Customers can see only their own orders
- Only admins can open the admin page
- Login is limited after 5 failed attempts
- Prices come from the database, not from the user

## Run
    python -m venv .venv
    source .venv/bin/activate        # Windows: .venv\Scripts\activate
    pip install -r requirements.txt
    flask --app app init-db
    flask --app app create-admin admin@example.test
    flask --app app run

Open http://127.0.0.1:5000. Do not use --debug during the demonstration.
Set SECRET_KEY to keep sessions across restarts. Set HTTPS=1 when served over HTTPS.

## Test
    python -m pytest -v | tee test_results.txt

## Known limitations (for Chapter 5)
- Registration refuses an existing email, which reveals that the account exists.
- Rate limiting is per IP address and email, so changing address bypasses it; registration is not limited.
- The cart is stored in a signed cookie: the user can read it (no prices are trusted from it).
- Local HTTP: the Secure cookie flag is off unless HTTPS=1.
- No multi-factor login, password reset or audit log.
