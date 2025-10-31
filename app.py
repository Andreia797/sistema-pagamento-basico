from __future__ import annotations

import os
import sqlite3
from contextlib import closing
from datetime import datetime
from pathlib import Path

from flask import (
    Flask,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
    flash,
)
from werkzeug.security import generate_password_hash, check_password_hash


BASE_DIR = Path(__file__).resolve().parent
DATABASE_PATH = BASE_DIR / "database.db"


def create_app() -> Flask:
    app = Flask(__name__)
    # IMPORTANT: In production use a strong random secret from env var
    app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-secret-change-me")
    app.config["DATABASE"] = str(DATABASE_PATH)

    @app.before_request
    def _open_db_connection() -> None:
        if "db" not in g:
            g.db = sqlite3.connect(app.config["DATABASE"], detect_types=sqlite3.PARSE_DECLTYPES)
            g.db.row_factory = sqlite3.Row

    @app.teardown_appcontext
    def _close_db_connection(exception: Exception | None) -> None:  # noqa: ARG001 (Flask signature)
        db = g.pop("db", None)
        if db is not None:
            db.close()

    def init_db() -> None:
        with closing(sqlite3.connect(app.config["DATABASE"])) as db:
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    balance REAL NOT NULL DEFAULT 100.0
                );
                """
            )
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS transactions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    sender_id INTEGER NOT NULL,
                    receiver_id INTEGER NOT NULL,
                    amount REAL NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY(sender_id) REFERENCES users(id),
                    FOREIGN KEY(receiver_id) REFERENCES users(id)
                );
                """
            )
            db.commit()

    # Ensure DB exists with required schema on startup
    init_db()

    def get_current_user() -> sqlite3.Row | None:
        user_id = session.get("user_id")
        if not user_id:
            return None
        cur = g.db.execute("SELECT id, username, balance FROM users WHERE id = ?", (user_id,))
        return cur.fetchone()

    def require_login():
        if not session.get("user_id"):
            return redirect(url_for("login"))
        return None

    @app.route("/")
    def index():
        if session.get("user_id"):
            return redirect(url_for("dashboard"))
        return redirect(url_for("login"))

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")

            if not username or not password:
                flash("Utilizador e palavra-passe são obrigatórios.", "error")
                return render_template("register.html")

            password_hash = generate_password_hash(password)

            try:
                with g.db:
                    g.db.execute(
                        "INSERT INTO users (username, password_hash, balance) VALUES (?, ?, ?)",
                        (username, password_hash, 100.0),
                    )
                flash("Registo efetuado com sucesso. Faça login.", "success")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                flash("Nome de utilizador já existe.", "error")

        return render_template("register.html")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")

            cur = g.db.execute("SELECT id, username, password_hash FROM users WHERE username = ?", (username,))
            user = cur.fetchone()
            if user and check_password_hash(user["password_hash"], password):
                session["user_id"] = user["id"]
                flash("Sessão iniciada.", "success")
                return redirect(url_for("dashboard"))

            flash("Credenciais inválidas.", "error")

        return render_template("login.html")

    @app.route("/logout")
    def logout():
        session.clear()
        flash("Sessão terminada.", "info")
        return redirect(url_for("login"))

    @app.route("/dashboard")
    def dashboard():
        redirect_resp = require_login()
        if redirect_resp:
            return redirect_resp

        user = get_current_user()
        # List other users to facilitate testing transfers
        users_cur = g.db.execute(
            "SELECT id, username FROM users WHERE id != ? ORDER BY username ASC",
            (user["id"],),
        )
        other_users = users_cur.fetchall()
        return render_template("dashboard.html", user=user, other_users=other_users)

    @app.route("/transfer", methods=["GET", "POST"])
    def transfer():
        redirect_resp = require_login()
        if redirect_resp:
            return redirect_resp

        user = get_current_user()
        if request.method == "POST":
            recipient_username = request.form.get("recipient", "").strip()
            try:
                amount = float(request.form.get("amount", "0").replace(",", "."))
            except ValueError:
                amount = -1.0

            if amount <= 0:
                flash("Montante inválido.", "error")
                return redirect(url_for("transfer"))

            # Load fresh balances inside a transaction
            try:
                with g.db:
                    sender_row = g.db.execute(
                        "SELECT id, balance FROM users WHERE id = ? FOR UPDATE", (user["id"],)
                    ).fetchone()
            except sqlite3.OperationalError:
                # SQLite does not support FOR UPDATE; emulate with immediate transaction
                pass

            with g.db:
                sender = g.db.execute(
                    "SELECT id, balance FROM users WHERE id = ?",
                    (user["id"],),
                ).fetchone()
                recipient = g.db.execute(
                    "SELECT id, username, balance FROM users WHERE username = ?",
                    (recipient_username,),
                ).fetchone()

                if recipient is None:
                    flash("Destinatário não existe.", "error")
                    return redirect(url_for("transfer"))
                if recipient["id"] == user["id"]:
                    flash("Não pode transferir para si próprio.", "error")
                    return redirect(url_for("transfer"))
                if sender["balance"] < amount:
                    flash("Saldo insuficiente.", "error")
                    return redirect(url_for("transfer"))

                new_sender_balance = sender["balance"] - amount
                new_recipient_balance = recipient["balance"] + amount

                g.db.execute("UPDATE users SET balance = ? WHERE id = ?", (new_sender_balance, sender["id"]))
                g.db.execute(
                    "UPDATE users SET balance = ? WHERE id = ?",
                    (new_recipient_balance, recipient["id"]),
                )
                g.db.execute(
                    "INSERT INTO transactions (sender_id, receiver_id, amount, created_at) VALUES (?, ?, ?, ?)",
                    (sender["id"], recipient["id"], amount, datetime.utcnow().isoformat()),
                )

            flash("Transferência efetuada.", "success")
            return redirect(url_for("dashboard"))

        # GET
        users_cur = g.db.execute(
            "SELECT username FROM users WHERE id != ? ORDER BY username ASC",
            (user["id"],),
        )
        recipients = [row["username"] for row in users_cur.fetchall()]
        return render_template("transfer.html", user=user, recipients=recipients)

    @app.route("/history")
    def history():
        redirect_resp = require_login()
        if redirect_resp:
            return redirect_resp

        user = get_current_user()
        cur = g.db.execute(
            """
            SELECT t.id, u1.username AS sender, u2.username AS receiver, t.amount, t.created_at
            FROM transactions t
            JOIN users u1 ON u1.id = t.sender_id
            JOIN users u2 ON u2.id = t.receiver_id
            WHERE t.sender_id = ? OR t.receiver_id = ?
            ORDER BY t.id DESC
            LIMIT 50
            """,
            (user["id"], user["id"]),
        )
        items = cur.fetchall()
        return render_template("history.html", user=user, items=items)

    return app


app = create_app()

if __name__ == "__main__":
    app.run(debug=True, host="127.0.0.1", port=int(os.environ.get("PORT", 5000)))


