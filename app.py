import os
import secrets
from decimal import Decimal, InvalidOperation
from urllib.parse import urlparse
from functools import wraps

import psycopg
from psycopg.rows import dict_row
from flask import Flask, render_template, request, redirect, url_for, flash, session
from werkzeug.security import generate_password_hash, check_password_hash
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)
app.secret_key = os.getenv("SECRET_KEY")

DATABASE_URL = os.getenv("DATABASE_URL")


def get_db():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def init_db():
    with get_db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id SERIAL PRIMARY KEY,
                full_name VARCHAR(120) NOT NULL,
                username VARCHAR(40) UNIQUE NOT NULL,
                email VARCHAR(150) UNIQUE NOT NULL,
                phone VARCHAR(30) NOT NULL,
                referral_code VARCHAR(30) UNIQUE NOT NULL,
                referred_by INTEGER REFERENCES users(id),
                password_hash TEXT NOT NULL,
                balance NUMERIC(12,2) DEFAULT 0,
                deposit_balance NUMERIC(12,2) DEFAULT 0,
                withdrawal_balance NUMERIC(12,2) DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS transactions (
                id SERIAL PRIMARY KEY,
                user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
                transaction_type VARCHAR(30) NOT NULL,
                amount NUMERIC(12,2) NOT NULL,
                status VARCHAR(30) DEFAULT 'pending',
                description TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS tasks (
                id SERIAL PRIMARY KEY,
                user_id INTEGER REFERENCES users(id),
                title VARCHAR(150) NOT NULL,
                description TEXT,
                platform VARCHAR(50),
                reward NUMERIC(12,2) NOT NULL,
                status VARCHAR(30) DEFAULT 'pending',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        conn.execute("""
            ALTER TABLE tasks
            ADD COLUMN IF NOT EXISTS user_id INTEGER REFERENCES users(id),
            ADD COLUMN IF NOT EXISTS platform TEXT,
            ADD COLUMN IF NOT EXISTS task_type TEXT,
            ADD COLUMN IF NOT EXISTS quantity INTEGER DEFAULT 0,
            ADD COLUMN IF NOT EXISTS total_cost NUMERIC(12,2) DEFAULT 0,
            ADD COLUMN IF NOT EXISTS completed_count INTEGER DEFAULT 0
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS referrals (
                id SERIAL PRIMARY KEY,
                referrer_id INTEGER REFERENCES users(id),
                referred_id INTEGER UNIQUE REFERENCES users(id),
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)



        conn.execute("""
            CREATE TABLE IF NOT EXISTS withdrawals (
                id SERIAL PRIMARY KEY,
                user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
                amount NUMERIC(12,2) NOT NULL,
                bank_name VARCHAR(100) NOT NULL,
                account_name VARCHAR(120) NOT NULL,
                account_number VARCHAR(10) NOT NULL,
                status VARCHAR(30) NOT NULL DEFAULT 'pending',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS deposits (
                id SERIAL PRIMARY KEY,
                user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
                amount NUMERIC(12,2) NOT NULL,
                sender_name VARCHAR(120) NOT NULL,
                status VARCHAR(30) NOT NULL DEFAULT 'pending',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

def login_required(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        if not session.get("user_id"):
            return redirect(url_for("login"))
        return func(*args, **kwargs)
    return wrapper


@app.route("/")
def welcome():
    return render_template("welcome.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        full_name = request.form.get("full_name", "").strip()
        username = request.form.get("username", "").strip().lower()
        email = request.form.get("email", "").strip().lower()
        phone = request.form.get("phone", "").strip()
        referral = request.form.get("referral", "").strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not all([full_name, username, email, phone, password]):
            flash("Please complete all required fields.", "error")
            return redirect(url_for("register"))

        if len(password) < 8:
            flash("Password must contain at least 8 characters.", "error")
            return redirect(url_for("register"))

        if password != confirm_password:
            flash("Passwords do not match.", "error")
            return redirect(url_for("register"))

        if len(username) < 3:
            flash("Username must contain at least 3 characters.", "error")
            return redirect(url_for("register"))

        try:
            with get_db() as conn:
                referrer = None

                if referral:
                    referrer = conn.execute(
                        "SELECT id FROM users WHERE username = %s",
                        (referral.lower(),)
                    ).fetchone()

                    if not referrer:
                        flash("Referral username does not exist.", "error")
                        return redirect(url_for("register"))

                code = secrets.token_hex(5).upper()

                hashed_password = generate_password_hash(password)

                user = conn.execute("""
                    INSERT INTO users
                    (name, username, email, password, phone, full_name,
                     referral_code, referred_by, password_hash)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                    RETURNING id
                """, (
                    full_name,
                    username,
                    email,
                    hashed_password,
                    phone,
                    full_name,
                    code,
                    referrer["id"] if referrer else None,
                    hashed_password
                )).fetchone()

                if referrer:
                    conn.execute("""
                        INSERT INTO referrals (referrer_id, referred_id)
                        VALUES (%s, %s)
                    """, (referrer["id"], user["id"]))

            flash("Registration successful. Please log in.", "success")
            return redirect(url_for("login"))

        except psycopg.errors.UniqueViolation:
            flash("Username or email already exists.", "error")
        except Exception:
            app.logger.exception("Registration failed")
            flash("Registration failed. Please try again.", "error")

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        identity = request.form.get("identity", "").strip().lower()
        password = request.form.get("password", "")

        with get_db() as conn:
            user = conn.execute("""
                SELECT * FROM users
                WHERE username = %s OR email = %s
            """, (identity, identity)).fetchone()

        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            return redirect(url_for("dashboard"))

        flash("Incorrect username, email or password.", "error")

    return render_template("login.html")


@app.route("/dashboard")
@login_required
def dashboard():
    with get_db() as conn:
        user = conn.execute("""
            SELECT * FROM users WHERE id = %s
        """, (session["user_id"],)).fetchone()

        referrals = conn.execute("""
            SELECT COUNT(*) AS total FROM referrals
            WHERE referrer_id = %s
        """, (user["id"],)).fetchone()["total"]

        tasks = conn.execute("""
            SELECT COUNT(*) AS total FROM tasks
            WHERE status = 'active'
        """).fetchone()["total"]

        transactions = conn.execute("""
            SELECT * FROM transactions
            WHERE user_id = %s
            ORDER BY created_at DESC LIMIT 5
        """, (user["id"],)).fetchall()

    return render_template(
        "dashboard.html",
        user=user,
        referrals=referrals,
        tasks=tasks,
        transactions=transactions
    )



@app.route("/withdraw", methods=["GET", "POST"])
@login_required
def withdraw():

    user_id = session["user_id"]

    if request.method == "POST":
        amount_text = request.form.get("amount", "").strip()
        bank_name = request.form.get("bank_name", "").strip()
        account_name = request.form.get("account_name", "").strip()
        account_number = request.form.get("account_number", "").strip()

        try:
            amount = Decimal(amount_text)
            if not amount.is_finite():
                raise InvalidOperation
            amount = amount.quantize(Decimal("0.01"))
        except (InvalidOperation, ValueError):
            flash("Enter a valid withdrawal amount.", "error")
            return redirect(url_for("withdraw"))

        if amount < Decimal("200.00"):
            flash("Minimum withdrawal amount is ₦200.", "error")
            return redirect(url_for("withdraw"))

        if not bank_name or not account_name:
            flash("Please complete all bank details.", "error")
            return redirect(url_for("withdraw"))

        if len(account_number) != 10 or not account_number.isdigit():
            flash("Enter a valid 10-digit Nigerian bank account number.", "error")
            return redirect(url_for("withdraw"))

        try:
            with get_db() as conn:
                user = conn.execute("""
                    SELECT withdrawal_balance
                    FROM users
                    WHERE id = %s
                    FOR UPDATE
                """, (user_id,)).fetchone()

                if not user:
                    session.clear()
                    return redirect(url_for("login"))

                referral_count = conn.execute("""
                    SELECT COUNT(*) AS total
                    FROM referrals
                    WHERE referrer_id = %s
                """, (user_id,)).fetchone()["total"]

                if referral_count < 3:
                    flash(
                        f"You need 3 registered referrals before withdrawing. "
                        f"You currently have {referral_count}/3.",
                        "error"
                    )
                    return redirect(url_for("withdraw"))

                pending = conn.execute("""
                    SELECT COALESCE(SUM(amount), 0) AS total
                    FROM withdrawals
                    WHERE user_id = %s AND status = 'pending'
                """, (user_id,)).fetchone()["total"]

                balance = Decimal(str(user["withdrawal_balance"] or 0))
                available = balance - Decimal(str(pending or 0))

                if amount > available:
                    flash(
                        f"Insufficient available earnings. Your available "
                        f"withdrawal balance is ₦{available:,.2f}.",
                        "error"
                    )
                    return redirect(url_for("withdraw"))

                conn.execute("""
                    INSERT INTO withdrawals
                    (user_id, amount, bank_name, account_name,
                     account_number, status)
                    VALUES (%s, %s, %s, %s, %s, 'pending')
                """, (
                    user_id, amount, bank_name,
                    account_name, account_number
                ))

            flash(
                "Withdrawal request submitted successfully. "
                "Your request is awaiting approval.",
                "success"
            )
            return redirect(url_for("withdraw"))

        except Exception:
            app.logger.exception("Withdrawal request failed")
            flash("Unable to submit withdrawal request. Please try again.", "error")
            return redirect(url_for("withdraw"))

    with get_db() as conn:
        user = conn.execute("""
            SELECT withdrawal_balance
            FROM users
            WHERE id = %s
        """, (user_id,)).fetchone()

        if not user:
            session.clear()
            return redirect(url_for("login"))

        referrals = conn.execute("""
            SELECT COUNT(*) AS total
            FROM referrals
            WHERE referrer_id = %s
        """, (user_id,)).fetchone()["total"]

        pending = conn.execute("""
            SELECT COALESCE(SUM(amount), 0) AS total
            FROM withdrawals
            WHERE user_id = %s AND status = 'pending'
        """, (user_id,)).fetchone()["total"]

    from decimal import Decimal
    available_balance = (
        Decimal(str(user["withdrawal_balance"] or 0))
        - Decimal(str(pending or 0))
    )

    return render_template(
        "withdraw.html",
        referrals=referrals,
        available_balance=available_balance
    )



@app.route("/deposit", methods=["GET", "POST"])
@login_required
def deposit():

    if request.method == "POST":
        step = request.form.get("step", "")

        if step == "amount":
            try:
                amount = Decimal(request.form.get("amount", "").strip())
                if not amount.is_finite():
                    raise InvalidOperation
                amount = amount.quantize(Decimal("0.01"))
            except (InvalidOperation, ValueError):
                flash("Enter a valid deposit amount.", "error")
                return redirect(url_for("deposit"))

            if amount < Decimal("1000.00"):
                flash("Minimum deposit is ₦1,000.", "error")
                return redirect(url_for("deposit"))

            session["deposit_amount"] = str(amount)
            session["deposit_step"] = "payment"
            return redirect(url_for("deposit"))

        if step == "confirm":
            sender_name = request.form.get("sender_name", "").strip()
            amount_text = session.get("deposit_amount")

            if not amount_text:
                flash("Please enter your deposit amount first.", "error")
                return redirect(url_for("deposit"))

            if len(sender_name) < 2 or len(sender_name) > 120:
                flash("Enter the name used to make the transfer.", "error")
                return redirect(url_for("deposit"))

            try:
                amount = Decimal(amount_text)

                with get_db() as conn:
                    conn.execute("""
                        INSERT INTO deposits
                        (user_id, amount, sender_name, status)
                        VALUES (%s, %s, %s, 'pending')
                    """, (
                        session["user_id"],
                        amount,
                        sender_name
                    ))

                session.pop("deposit_amount", None)
                session.pop("deposit_step", None)

                flash(
                    "Deposit confirmation submitted. Your payment is awaiting verification.",
                    "success"
                )
                return redirect(url_for("deposit"))

            except Exception:
                app.logger.exception("Deposit confirmation failed")
                flash("Unable to submit confirmation. Please try again.", "error")
                return redirect(url_for("deposit"))

    stage = session.get("deposit_step", "amount")
    amount = session.get("deposit_amount", "")

    return render_template(
        "deposit.html",
        stage=stage,
        amount=amount
    )




TASK_PRICES = {
    "instagram_follow": ("Instagram", "Follow", 4),
    "instagram_like": ("Instagram", "Like", 5),
    "instagram_comment": ("Instagram", "Comment", 7),
    "tiktok_follow": ("TikTok", "Follow", 8),
    "tiktok_like": ("TikTok", "Like", 5),
    "tiktok_comment": ("TikTok", "Comment", 6),
    "whatsapp_join": ("WhatsApp", "Join Group", 10),
    "telegram_join": ("Telegram", "Join Group/Channel", 8),
    "youtube_subscribe": ("YouTube", "Subscribe", 10),
    "youtube_comment": ("YouTube", "Comment", 7),
}


@app.route("/create-task", methods=["GET", "POST"])
@login_required
def create_task():
    if request.method == "POST":
        task_type = request.form.get("task_type", "").strip()
        task_link = request.form.get("task_link", "").strip()
        instructions = request.form.get("instructions", "").strip()

        if task_type not in TASK_PRICES:
            flash("Please select a valid task type.", "error")
            return redirect(url_for("create_task"))

        platform, action, price = TASK_PRICES[task_type]

        try:
            quantity = int(request.form.get("quantity", "0"))
        except (ValueError, TypeError):
            quantity = 0

        if quantity < 1 or quantity > 10000:
            flash("Choose between 1 and 10,000 people.", "error")
            return redirect(url_for("create_task"))

        parsed = urlparse(task_link)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            flash("Enter a valid page, post, group or channel link.", "error")
            return redirect(url_for("create_task"))

        total_cost = Decimal(price) * Decimal(quantity)
        title = f"{platform} {action}"

        try:
            with get_db() as conn:
                user = conn.execute("""
                    SELECT deposit_balance
                    FROM users
                    WHERE id = %s
                    FOR UPDATE
                """, (session["user_id"],)).fetchone()

                if not user:
                    flash("Your account could not be found.", "error")
                    return redirect(url_for("dashboard"))

                available = Decimal(str(user["deposit_balance"] or 0))

                if available < total_cost:
                    flash(
                        f"Insufficient deposit balance. You need ₦{total_cost:,.2f}.",
                        "error"
                    )
                    return redirect(url_for("create_task"))

                conn.execute("""
                    UPDATE users
                    SET deposit_balance = deposit_balance - %s
                    WHERE id = %s
                """, (total_cost, session["user_id"]))

                conn.execute("""
                    INSERT INTO tasks
                    (user_id, title, instructions, reward, plan, status,
                     task_link, platform, task_type, quantity, total_cost,
                     completed_count)
                    VALUES (%s, %s, %s, %s, %s, 'active',
                            %s, %s, %s, %s, %s, 0)
                """, (
                    session["user_id"], title, instructions,
                    float(price), "standard", task_link, platform,
                    task_type, quantity, total_cost
                ))

                conn.execute("""
                    INSERT INTO transactions
                    (user_id, kind, amount, details, status)
                    VALUES (%s, %s, %s, %s, %s)
                """, (
                    session["user_id"],
                    "task_publish",
                    float(total_cost),
                    f"Published {quantity} {platform} {action} tasks",
                    "completed"
                ))

            flash("Your task has been published successfully!", "success")
            return redirect(url_for("social_tasks"))

        except Exception:
            app.logger.exception("Task publishing failed")
            flash("Unable to publish your task. Please try again.", "error")
            return redirect(url_for("create_task"))

    with get_db() as conn:
        user = conn.execute("""
            SELECT deposit_balance FROM users WHERE id = %s
        """, (session["user_id"],)).fetchone()

    return render_template(
        "create_task.html",
        balance=user["deposit_balance"] if user else 0
    )


@app.route("/social-tasks")
@login_required
def social_tasks():
    with get_db() as conn:
        tasks = conn.execute("""
            SELECT t.*, u.username
            FROM tasks t
            LEFT JOIN users u ON u.id = t.user_id
            WHERE t.status = 'active'
              AND COALESCE(t.quantity, 0) > COALESCE(t.completed_count, 0)
            ORDER BY t.created_at DESC
        """).fetchall()

    return render_template("social_tasks.html", tasks=tasks)




# ================= WORLDTASK ADMIN =================

ADMIN_PASSWORD = "WorldAdmin@50"


def admin_required(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        if not session.get("worldtask_admin"):
            return redirect(url_for("admin_login"))
        return func(*args, **kwargs)
    return wrapper


@app.route("/world-admin", methods=["GET", "POST"])
def admin_login():
    if request.method == "POST":
        password = request.form.get("password", "")

        if secrets.compare_digest(password, ADMIN_PASSWORD):
            session["worldtask_admin"] = True
            return redirect(url_for("admin_dashboard"))

        flash("Incorrect admin password.", "error")

    return render_template("admin_login.html")


@app.route("/world-admin/logout")
@admin_required
def admin_logout():
    session.pop("worldtask_admin", None)
    flash("Admin logged out successfully.", "success")
    return redirect(url_for("admin_login"))


@app.route("/world-admin/dashboard")
@admin_required
def admin_dashboard():
    with get_db() as conn:
        stats = conn.execute("""
            SELECT
                (SELECT COUNT(*) FROM users) AS users,
                (SELECT COUNT(*) FROM deposits WHERE status = 'pending') AS deposits,
                (SELECT COUNT(*) FROM withdrawals WHERE status = 'pending') AS withdrawals,
                (SELECT COUNT(*) FROM tasks WHERE status = 'active') AS tasks
        """).fetchone()

        deposits = conn.execute("""
            SELECT d.*, u.username, u.email
            FROM deposits d
            LEFT JOIN users u ON u.id = d.user_id
            WHERE d.status = 'pending'
            ORDER BY d.created_at DESC
        """).fetchall()

        withdrawals = conn.execute("""
            SELECT w.*, u.username, u.email
            FROM withdrawals w
            LEFT JOIN users u ON u.id = w.user_id
            WHERE w.status = 'pending'
            ORDER BY w.submitted_at DESC
        """).fetchall()

        users = conn.execute("""
            SELECT id, username, email,
                   COALESCE(full_name, fullname, name, username) AS display_name,
                   deposit_balance, withdrawal_balance, created_at
            FROM users
            ORDER BY id DESC
            LIMIT 100
        """).fetchall()

        tasks = conn.execute("""
            SELECT * FROM tasks
            ORDER BY created_at DESC
            LIMIT 30
        """).fetchall()

    return render_template(
        "admin_dashboard.html",
        stats=stats,
        deposits=deposits,
        withdrawals=withdrawals,
        users=users,
        tasks=tasks
    )


@app.route("/world-admin/review/<kind>/<int:request_id>/<action>", methods=["POST"])
@admin_required
def admin_review(kind, request_id, action):
    if kind not in ("deposit", "withdrawal"):
        flash("Invalid request type.", "error")
        return redirect(url_for("admin_dashboard"))

    if action not in ("approve", "reject", "close"):
        flash("Invalid review action.", "error")
        return redirect(url_for("admin_dashboard"))

    table = "deposits" if kind == "deposit" else "withdrawals"

    try:
        with get_db() as conn:
            item = conn.execute(
                f"SELECT * FROM {table} WHERE id = %s FOR UPDATE",
                (request_id,)
            ).fetchone()

            if not item:
                flash("Request not found.", "error")
                return redirect(url_for("admin_dashboard"))

            if item["status"] != "pending":
                flash("This request has already been reviewed.", "error")
                return redirect(url_for("admin_dashboard"))

            if action == "approve":
                amount = Decimal(str(item["amount"]))
                user_id = item["user_id"]

                if kind == "deposit":
                    conn.execute("""
                        UPDATE users
                        SET deposit_balance = COALESCE(deposit_balance, 0) + %s
                        WHERE id = %s
                    """, (amount, user_id))

                    conn.execute("""
                        INSERT INTO transactions
                        (user_id, kind, amount, details, status)
                        VALUES (%s, 'deposit_approved', %s, %s, 'completed')
                    """, (
                        user_id, float(amount),
                        f"Admin approved deposit request #{request_id}"
                    ))

                else:
                    user = conn.execute("""
                        SELECT withdrawal_balance
                        FROM users
                        WHERE id = %s
                        FOR UPDATE
                    """, (user_id,)).fetchone()

                    if not user:
                        flash("The withdrawal user's account was not found.", "error")
                        return redirect(url_for("admin_dashboard"))

                    balance = Decimal(str(user["withdrawal_balance"] or 0))

                    if balance < amount:
                        flash(
                            "Cannot approve: user's withdrawal balance is insufficient.",
                            "error"
                        )
                        return redirect(url_for("admin_dashboard"))

                    conn.execute("""
                        UPDATE users
                        SET withdrawal_balance = withdrawal_balance - %s
                        WHERE id = %s
                    """, (amount, user_id))

                    conn.execute("""
                        INSERT INTO transactions
                        (user_id, kind, amount, details, status)
                        VALUES (%s, 'withdrawal_approved', %s, %s, 'completed')
                    """, (
                        user_id, float(amount),
                        f"Admin approved withdrawal request #{request_id}"
                    ))

                new_status = "approved"

            elif action == "reject":
                new_status = "rejected"
            else:
                new_status = "closed"

            if kind == "deposit":
                conn.execute("""
                    UPDATE deposits
                    SET status = %s,
                        reviewed_at = CURRENT_TIMESTAMP,
                        reviewed_by = 'admin'
                    WHERE id = %s
                """, (new_status, request_id))
            else:
                conn.execute("""
                    UPDATE withdrawals
                    SET status = %s,
                        reviewed_at = CURRENT_TIMESTAMP,
                        reviewed_by = 1
                    WHERE id = %s
                """, (new_status, request_id))

        flash(f"{kind.title()} request {new_status}.", "success")

    except Exception:
        app.logger.exception("Admin request review failed")
        flash("Unable to review this request. Please try again.", "error")

    return redirect(url_for("admin_dashboard"))


@app.route("/world-admin/create-task", methods=["POST"])
@admin_required
def admin_create_task():
    task_type = request.form.get("task_type", "").strip()
    task_link = request.form.get("task_link", "").strip()
    instructions = request.form.get("instructions", "").strip()

    if task_type not in TASK_PRICES:
        flash("Choose a valid task type.", "error")
        return redirect(url_for("admin_dashboard"))

    platform, action, price = TASK_PRICES[task_type]

    try:
        quantity = int(request.form.get("quantity", "0"))
    except (ValueError, TypeError):
        quantity = 0

    parsed = urlparse(task_link)

    if quantity < 1 or quantity > 10000:
        flash("Quantity must be between 1 and 10,000.", "error")
        return redirect(url_for("admin_dashboard"))

    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        flash("Enter a valid task link.", "error")
        return redirect(url_for("admin_dashboard"))

    total_cost = Decimal(price) * Decimal(quantity)

    try:
        with get_db() as conn:
            conn.execute("""
                INSERT INTO tasks
                (user_id, title, instructions, reward, plan, status,
                 task_link, platform, task_type, quantity, total_cost,
                 completed_count)
                VALUES
                (NULL, %s, %s, %s, 'admin_free', 'active',
                 %s, %s, %s, %s, %s, 0)
            """, (
                f"{platform} {action}",
                instructions,
                float(price),
                task_link,
                platform,
                task_type,
                quantity,
                total_cost
            ))

        flash("Free admin task published successfully.", "success")

    except Exception:
        app.logger.exception("Admin task creation failed")
        flash("Unable to publish the free task.", "error")

    return redirect(url_for("admin_dashboard"))

# =============== END WORLDTASK ADMIN ===============


@app.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("welcome"))


@app.errorhandler(404)
def not_found(error):
    return render_template("404.html"), 404


with app.app_context():
    init_db()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
