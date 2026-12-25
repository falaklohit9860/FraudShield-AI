
import os
import sqlite3
import secrets
import logging
import csv
import io

from datetime import datetime, timedelta
from functools import wraps

import joblib
import pandas as pd

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    flash,
    session,
    Response
)

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)

from database import get_connection, initialize_database


# ==========================================
# 1. FLASK CONFIGURATION
# ==========================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

app = Flask(__name__)

app.secret_key = os.environ.get(
    "FLASK_SECRET_KEY",
    secrets.token_hex(32)
)

app.config["SESSION_PERMANENT"] = False

logging.basicConfig(level=logging.INFO)


# ==========================================
# 2. LOAD TRAINED AI MODEL
# ==========================================

MODEL_PATH = os.path.join(
    BASE_DIR,
    "model",
    "fraud_detection_model.pkl"
)

fraud_model = None

try:
    if os.path.exists(MODEL_PATH):
        fraud_model = joblib.load(MODEL_PATH)
        print("Fraud Detection AI Model Loaded Successfully!")
    else:
        print("WARNING: Fraud detection model not found.")

except Exception:
    app.logger.exception("Unable to load fraud detection model.")


# ==========================================
# 3. INITIALIZE DATABASE
# ==========================================

initialize_database()


# ==========================================
# 4. LOGIN REQUIRED DECORATOR
# ==========================================

def login_required(route_function):

    @wraps(route_function)
    def wrapper(*args, **kwargs):

        if "user_id" not in session:
            flash("Please login to continue.", "warning")
            return redirect(url_for("login"))

        return route_function(*args, **kwargs)

    return wrapper


# ==========================================
# 5. HOME ROUTE
# ==========================================

@app.route("/")
def home():

    if "user_id" in session:
        return redirect(url_for("dashboard"))

    return redirect(url_for("login"))


# ==========================================
# 6. REGISTER ROUTE
# ==========================================

@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        name = request.form.get(
            "name", ""
        ).strip()

        email = request.form.get(
            "email", ""
        ).strip().lower()

        password = request.form.get(
            "password", ""
        )

        confirm_password = request.form.get(
            "confirm_password", ""
        )

        # Validate fields
        if not name or not email or not password:

            flash(
                "Please fill in all required fields.",
                "error"
            )

            return render_template("register.html")

        if len(name) > 100:

            flash(
                "Name must not exceed 100 characters.",
                "error"
            )

            return render_template("register.html")

        if len(email) > 254 or "@" not in email:

            flash(
                "Please enter a valid email address.",
                "error"
            )

            return render_template("register.html")

        if len(password) < 8:

            flash(
                "Password must contain at least 8 characters.",
                "error"
            )

            return render_template("register.html")

        if confirm_password and password != confirm_password:

            flash(
                "Passwords do not match.",
                "error"
            )

            return render_template("register.html")

        conn = None

        try:

            conn = get_connection()

            # Check whether email already exists
            existing_user = conn.execute(
                """
                SELECT id
                FROM users
                WHERE LOWER(email) = LOWER(?)
                """,
                (email,)
            ).fetchone()

            if existing_user:

                flash(
                    "This email is already registered. Please login.",
                    "error"
                )

                return render_template("register.html")

            # Hash password
            password_hash = generate_password_hash(password)

            # Insert new user
            cursor = conn.execute(
                """
                INSERT INTO users
                (name, email, password, role)
                VALUES (?, ?, ?, ?)
                """,
                (
                    name,
                    email,
                    password_hash,
                    "user"
                )
            )

            conn.commit()

            if cursor.lastrowid is None:
                raise RuntimeError("User account was not created.")

            app.logger.info(
                "New user registered successfully. User ID: %s",
                cursor.lastrowid
            )

            flash(
                "Registration successful! Please login with your account.",
                "success"
            )

            return redirect(url_for("login"))

        except sqlite3.IntegrityError:

            if conn:
                conn.rollback()

            app.logger.exception(
                "Registration database integrity error."
            )

            flash(
                "This email is already registered or account details are invalid.",
                "error"
            )

        except sqlite3.Error as e:

            if conn:
                conn.rollback()

            app.logger.exception(
                "SQLite registration error: %s",
                str(e)
            )

            flash(
                "Database Error: " + str(e),
                "error"
            )

        except Exception as e:

            if conn:
                conn.rollback()

            app.logger.exception(
                "Registration failed: %s",
                str(e)
            )

            flash(
                "Registration Error: " + str(e),
                "error"
            )

        finally:

            if conn:
                conn.close()

    return render_template("register.html")


# ==========================================
# 7. LOGIN ROUTE
# ==========================================

@app.route("/login", methods=["GET", "POST"])
def login():

    if "user_id" in session:
        return redirect(url_for("dashboard"))

    if request.method == "POST":

        email = request.form.get(
            "email", ""
        ).strip().lower()

        password = request.form.get(
            "password", ""
        )

        conn = get_connection()

        try:

            user = conn.execute(
                """
                SELECT id, name, email, password, role
                FROM users
                WHERE email = ?
                """,
                (email,)
            ).fetchone()

        finally:
            conn.close()

        if user and check_password_hash(
            user["password"],
            password
        ):

            session.clear()

            session["user_id"] = user["id"]
            session["user_name"] = user["name"]
            session["user_role"] = user["role"]

            flash("Welcome back!", "success")

            return redirect(url_for("dashboard"))

        flash(
            "Invalid email or password.",
            "error"
        )

    return render_template("login.html")


# ==========================================
# 8. DASHBOARD ROUTE
# ==========================================

@app.route("/dashboard")
@login_required
def dashboard():

    user_id = session["user_id"]

    conn = get_connection()

    try:

        total = conn.execute(
            """
            SELECT COUNT(*) AS count
            FROM transactions
            WHERE user_id = ?
            """,
            (user_id,)
        ).fetchone()["count"]

        fraud = conn.execute(
            """
            SELECT COUNT(*) AS count
            FROM transactions
            WHERE user_id = ?
            AND LOWER(prediction) = 'fraud'
            """,
            (user_id,)
        ).fetchone()["count"]

        legitimate = conn.execute(
            """
            SELECT COUNT(*) AS count
            FROM transactions
            WHERE user_id = ?
            AND LOWER(prediction) = 'legitimate'
            """,
            (user_id,)
        ).fetchone()["count"]

        recent = conn.execute(
            """
            SELECT *
            FROM transactions
            WHERE user_id = ?
            ORDER BY id DESC
            LIMIT 6
            """,
            (user_id,)
        ).fetchall()

        seven_days_ago = (
            datetime.now() - timedelta(days=6)
        ).date()

        weekly_transactions = conn.execute(
            """
            SELECT prediction, created_at
            FROM transactions
            WHERE user_id = ?
            AND DATE(created_at) >= DATE(?)
            """,
            (
                user_id,
                seven_days_ago.strftime("%Y-%m-%d")
            )
        ).fetchall()

    finally:
        conn.close()

    fraud_rate = round(
        (fraud / total) * 100,
        2
    ) if total > 0 else 0

    chart_labels = []
    chart_fraud = []
    chart_legitimate = []

    for day_offset in range(6, -1, -1):

        current_date = (
            datetime.now() - timedelta(days=day_offset)
        ).date()

        chart_labels.append(
            current_date.strftime("%d %b")
        )

        daily_fraud = 0
        daily_legitimate = 0

        for transaction in weekly_transactions:

            created_at = transaction["created_at"]

            try:
                transaction_date = datetime.fromisoformat(
                    str(created_at)
                ).date()

            except (ValueError, TypeError):

                try:
                    transaction_date = datetime.strptime(
                        str(created_at)[:10],
                        "%Y-%m-%d"
                    ).date()

                except (ValueError, TypeError):
                    continue

            if transaction_date == current_date:

                if str(transaction["prediction"]).lower() == "fraud":
                    daily_fraud += 1

                elif str(transaction["prediction"]).lower() == "legitimate":
                    daily_legitimate += 1

        chart_fraud.append(daily_fraud)
        chart_legitimate.append(daily_legitimate)

    return render_template(
        "dashboard.html",
        total=total,
        fraud=fraud,
        legitimate=legitimate,
        fraud_rate=fraud_rate,
        recent=recent,
        chart_labels=chart_labels,
        chart_fraud=chart_fraud,
        chart_legitimate=chart_legitimate
    )


# ==========================================
# 9. TRANSACTION HISTORY ROUTE
# ==========================================

@app.route("/transactions")
@login_required
def transactions():

    user_id = session["user_id"]

    search_query = request.args.get("q", "").strip()

    selected_status = request.args.get(
        "status",
        "all"
    ).lower()

    allowed_statuses = [
        "all",
        "fraud",
        "legitimate"
    ]

    if selected_status not in allowed_statuses:
        selected_status = "all"

    conditions = ["user_id = ?"]
    parameters = [user_id]

    if search_query:

        search_pattern = f"%{search_query}%"

        conditions.append(
            """
            (
                CAST(id AS TEXT) LIKE ?
                OR transaction_type LIKE ?
                OR location LIKE ?
            )
            """
        )

        parameters.extend([
            search_pattern,
            search_pattern,
            search_pattern
        ])

    if selected_status in ["fraud", "legitimate"]:

        conditions.append(
            "LOWER(prediction) = ?"
        )

        parameters.append(selected_status)

    where_clause = " AND ".join(conditions)

    conn = get_connection()

    try:

        transaction_list = conn.execute(
            f"""
            SELECT *
            FROM transactions
            WHERE {where_clause}
            ORDER BY id DESC
            """,
            parameters
        ).fetchall()

        total_count = conn.execute(
            """
            SELECT COUNT(*) AS count
            FROM transactions
            WHERE user_id = ?
            """,
            (user_id,)
        ).fetchone()["count"]

        fraud_count = conn.execute(
            """
            SELECT COUNT(*) AS count
            FROM transactions
            WHERE user_id = ?
            AND LOWER(prediction) = 'fraud'
            """,
            (user_id,)
        ).fetchone()["count"]

        legitimate_count = conn.execute(
            """
            SELECT COUNT(*) AS count
            FROM transactions
            WHERE user_id = ?
            AND LOWER(prediction) = 'legitimate'
            """,
            (user_id,)
        ).fetchone()["count"]

    finally:
        conn.close()

    return render_template(
        "transactions.html",
        transactions=transaction_list,
        total_count=total_count,
        fraud_count=fraud_count,
        legitimate_count=legitimate_count,
        search_query=search_query,
        selected_status=selected_status
    )


# ==========================================
# 10. EXPORT TRANSACTIONS
# ==========================================

@app.route("/transactions/export")
@login_required
def export_transactions():

    user_id = session["user_id"]

    search_query = request.args.get("q", "").strip()

    selected_status = request.args.get(
        "status",
        "all"
    ).lower()

    if selected_status not in ["all", "fraud", "legitimate"]:
        selected_status = "all"

    conditions = ["user_id = ?"]
    parameters = [user_id]

    if search_query:

        search_pattern = f"%{search_query}%"

        conditions.append(
            """
            (
                CAST(id AS TEXT) LIKE ?
                OR transaction_type LIKE ?
                OR location LIKE ?
            )
            """
        )

        parameters.extend([
            search_pattern,
            search_pattern,
            search_pattern
        ])

    if selected_status in ["fraud", "legitimate"]:

        conditions.append(
            "LOWER(prediction) = ?"
        )

        parameters.append(selected_status)

    where_clause = " AND ".join(conditions)

    conn = get_connection()

    try:

        transactions_data = conn.execute(
            f"""
            SELECT
                id,
                amount,
                transaction_type,
                location,
                prediction,
                risk_score,
                created_at
            FROM transactions
            WHERE {where_clause}
            ORDER BY id DESC
            """,
            parameters
        ).fetchall()

    finally:
        conn.close()

    output = io.StringIO()

    writer = csv.writer(output)

    writer.writerow([
        "Transaction ID",
        "Amount",
        "Transaction Type",
        "Location",
        "Prediction",
        "Risk Score",
        "Date"
    ])

    for transaction in transactions_data:

        writer.writerow([
            transaction["id"],
            transaction["amount"],
            transaction["transaction_type"],
            transaction["location"],
            transaction["prediction"],
            transaction["risk_score"],
            transaction["created_at"]
        ])

    response = Response(
        output.getvalue(),
        mimetype="text/csv"
    )

    response.headers["Content-Disposition"] = (
        "attachment; filename=FraudShield_Transactions.csv"
    )

    return response


# ==========================================
# 11. FRAUD REPORTS
# ==========================================

@app.route("/reports")
@login_required
def reports():

    user_id = session["user_id"]

    conn = get_connection()

    try:

        summary = conn.execute(
            """
            SELECT
                COUNT(*) AS total,
                SUM(
                    CASE
                        WHEN LOWER(prediction) = 'fraud'
                        THEN 1 ELSE 0
                    END
                ) AS fraud,
                SUM(
                    CASE
                        WHEN LOWER(prediction) = 'legitimate'
                        THEN 1 ELSE 0
                    END
                ) AS legitimate,
                AVG(
                    CASE
                        WHEN LOWER(prediction) = 'fraud'
                        THEN risk_score
                    END
                ) AS avg_fraud_risk
            FROM transactions
            WHERE user_id = ?
            """,
            (user_id,)
        ).fetchone()

        high_risk = conn.execute(
            """
            SELECT *
            FROM transactions
            WHERE user_id = ?
            AND CAST(risk_score AS REAL) >= 70
            ORDER BY CAST(risk_score AS REAL) DESC, id DESC
            LIMIT 10
            """,
            (user_id,)
        ).fetchall()

        recent_fraud = conn.execute(
            """
            SELECT *
            FROM transactions
            WHERE user_id = ?
            AND LOWER(prediction) = 'fraud'
            ORDER BY id DESC
            LIMIT 10
            """,
            (user_id,)
        ).fetchall()

    finally:
        conn.close()

    total = summary["total"] or 0
    fraud = summary["fraud"] or 0
    legitimate = summary["legitimate"] or 0

    fraud_rate = round(
        (fraud / total) * 100,
        2
    ) if total else 0

    average_fraud_risk = round(
        summary["avg_fraud_risk"] or 0,
        2
    )

    return render_template(
        "reports.html",
        total=total,
        fraud=fraud,
        legitimate=legitimate,
        fraud_rate=fraud_rate,
        average_fraud_risk=average_fraud_risk,
        high_risk=high_risk,
        recent_fraud=recent_fraud
    )


# ==========================================
# 12. FRAUD DETECTION
# ==========================================

@app.route("/detect", methods=["GET", "POST"])
@login_required
def detect():

    prediction = None
    risk_score = None
    transaction_details = None
    error = None

    if request.method == "POST":

        try:

            if fraud_model is None:
                raise RuntimeError(
                    "AI model is not loaded. Please train the model first."
                )

            step = int(request.form.get("step", "1"))

            transaction_type = request.form.get(
                "transaction_type",
                ""
            ).upper()

            amount = float(request.form.get("amount", "0"))

            oldbalanceOrg = float(
                request.form.get("oldbalanceOrg", "0")
            )

            newbalanceOrig = float(
                request.form.get("newbalanceOrig", "0")
            )

            oldbalanceDest = float(
                request.form.get("oldbalanceDest", "0")
            )

            newbalanceDest = float(
                request.form.get("newbalanceDest", "0")
            )

            location = request.form.get(
                "location",
                ""
            ).strip()

            allowed_types = [
                "PAYMENT",
                "TRANSFER",
                "CASH_OUT",
                "DEBIT",
                "CASH_IN"
            ]

            if transaction_type not in allowed_types:
                raise ValueError("Please select a valid transaction type.")

            if step < 1:
                raise ValueError("Step must be at least 1.")

            if amount <= 0:
                raise ValueError("Amount must be greater than zero.")

            balances = [
                oldbalanceOrg,
                newbalanceOrig,
                oldbalanceDest,
                newbalanceDest
            ]

            if any(value < 0 for value in balances):
                raise ValueError("Account balances cannot be negative.")

            if not location:
                raise ValueError("Please enter transaction location.")

            input_data = pd.DataFrame([{
                "step": step,
                "type": transaction_type,
                "amount": amount,
                "oldbalanceOrg": oldbalanceOrg,
                "newbalanceOrig": newbalanceOrig,
                "oldbalanceDest": oldbalanceDest,
                "newbalanceDest": newbalanceDest
            }])

            probabilities = fraud_model.predict_proba(input_data)[0]

            fraud_index = list(
                fraud_model.classes_
            ).index(1)

            risk_score = round(
                float(probabilities[fraud_index]) * 100,
                2
            )

            predicted_class = int(
                fraud_model.predict(input_data)[0]
            )

            prediction = (
                "Fraud"
                if predicted_class == 1
                else "Legitimate"
            )

            transaction_details = {
                "amount": amount,
                "type": transaction_type,
                "location": location
            }

            conn = get_connection()

            try:

                conn.execute(
                    """
                    INSERT INTO transactions
                    (
                        user_id,
                        amount,
                        transaction_type,
                        location,
                        prediction,
                        risk_score,
                        created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        session["user_id"],
                        amount,
                        transaction_type,
                        location,
                        prediction,
                        risk_score,
                        datetime.now().strftime(
                            "%Y-%m-%d %H:%M:%S"
                        )
                    )
                )

                conn.commit()

            finally:
                conn.close()

            flash(
                "Transaction analyzed successfully!",
                "success"
            )

        except (ValueError, TypeError) as e:
            error = str(e)

        except Exception:

            app.logger.exception("Fraud detection failed.")

            error = (
                "Unable to analyze this transaction. "
                "Please check your input and try again."
            )

    return render_template(
        "detect.html",
        prediction=prediction,
        risk_score=risk_score,
        transaction_details=transaction_details,
        error=error
    )


# ==========================================
# 13. LOGOUT
# ==========================================

@app.route("/logout")
def logout():

    session.clear()

    flash(
        "You have been logged out.",
        "success"
    )

    return redirect(url_for("login"))


# ==========================================
# 14. RUN APPLICATION
# ==========================================

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )
