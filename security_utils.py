import bcrypt
import hashlib
import random
import smtplib
from email.message import EmailMessage
from datetime import datetime, timedelta
import os
from dotenv import load_dotenv
from email_validator import validate_email, EmailNotValidError # Import for email validation
import re # For password strength validation

load_dotenv() # Load environment variables

# Define constants for consistency
MAX_TRIES_PER_STAGE = 3
LOCKOUT_DURATION_MINUTES = 5
OTP_VALIDITY_MINUTES = 5 # OTP valid for 5 minutes

# Predefined security questions
SECURITY_QUESTIONS = [
    "What was your first pet's name?",
    "In what city were you born?",
    "What is your mother's maiden name?",
    "What was the make and model of your first car?",
    "What is your favorite book?"
]

def hash_password(password):
    """Hashes a password using bcrypt."""
    return bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')

def hash_security_answer(answer):
    """Hashes a security answer using bcrypt for consistency with password hashing."""
    return bcrypt.hashpw(answer.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')

def check_password(password, hashed_password):
    """Checks a plain-text password against a bcrypt hashed password."""
    try:
        return bcrypt.checkpw(password.encode('utf-8'), hashed_password.encode('utf-8'))
    except ValueError:
        # Handle cases where the hashed_password might be malformed or not a bcrypt hash
        return False

def check_security_answer(answer, hashed_answer):
    """Checks a plain-text security answer against a bcrypt hashed answer."""
    try:
        return bcrypt.checkpw(answer.encode('utf-8'), hashed_answer.encode('utf-8'))
    except ValueError:
        return False

def generate_otp():
    """Generates a 6-digit numeric OTP."""
    return str(random.randint(100000, 999999))

def send_otp_email(receiver_email, otp):
    """Sends an OTP to the specified email address."""
    sender_email = os.getenv("EMAIL_ADDRESS")
    app_password = os.getenv("EMAIL_PASSWORD")

    if not sender_email or not app_password:
        print("❌ Email sender credentials not found in environment variables. OTP email cannot be sent.")
        return False

    message = EmailMessage()
    message['Subject'] = 'Your FortiGuard OTP'
    message['From'] = sender_email
    message['To'] = receiver_email
    message.set_content(f'Your One-Time Password (OTP) for FortiGuard is: {otp}\n\nThis OTP is valid for {OTP_VALIDITY_MINUTES} minutes.')

    try:
        with smtplib.SMTP_SSL('smtp.gmail.com', 465) as smtp:
            smtp.login(sender_email, app_password)
            smtp.send_message(message)
        print("📧 OTP email sent successfully.")
        return True
    except Exception as e:
        print(f"❌ Failed to send OTP email: {e}")
        print("Please check your email address, app password, and internet connection.")
        return False

def handle_failed_attempt(cursor, connection, email, current_attempts):
    """
    Increments failed attempts and locks the account if MAX_TRIES_PER_STAGE is reached.
    Returns the updated failed attempts count.
    """
    current_attempts += 1
    if current_attempts >= MAX_TRIES_PER_STAGE:
        lock_time = datetime.now()
        cursor.execute("""
            UPDATE users
            SET is_locked = TRUE, failed_attempts = %s, lockout_time = %s
            WHERE email = %s
        """, (current_attempts, lock_time, email))
        connection.commit()
        print(f"❌ Too many failed attempts ({current_attempts}/{MAX_TRIES_PER_STAGE}). Account locked for {LOCKOUT_DURATION_MINUTES} minutes.")
    else:
        cursor.execute("""
            UPDATE users
            SET failed_attempts = %s
            WHERE email = %s
        """, (current_attempts, email))
        connection.commit()
        print(f"❌ Failed attempt {current_attempts}/{MAX_TRIES_PER_STAGE}. You have {MAX_TRIES_PER_STAGE - current_attempts} attempts remaining.")
    return current_attempts

def reset_failed_attempts(cursor, connection, email):
    """Resets failed attempts for a user."""
    cursor.execute("""
        UPDATE users
        SET failed_attempts = 0, is_locked = FALSE, lockout_time = NULL
        WHERE email = %s
    """, (email,))
    connection.commit()
    # print("✅ Failed attempts reset.") # Keep this silent unless debugging

# --- New Validation Functions ---

def validate_email_format(email):
    """Validates the format of an email address."""
    try:
        # validate_email returns a validated email object, we just need to know if it's valid
        v = validate_email(email)
        # Optionally, you can return v.email if you want the normalized email
        return True
    except EmailNotValidError as e:
        print(f"❌ Invalid email format: {e}")
        return False

def validate_password_strength(password):
    """
    Validates password strength:
    - Minimum 8 characters
    - At least one uppercase letter
    - At least one lowercase letter
    - At least one digit
    - At least one special character
    """
    if len(password) < 8:
        print("❌ Password must be at least 8 characters long.")
        return False
    if not re.search(r"[A-Z]", password):
        print("❌ Password must contain at least one uppercase letter.")
        return False
    if not re.search(r"[a-z]", password):
        print("❌ Password must contain at least one lowercase letter.")
        return False
    if not re.search(r"\d", password):
        print("❌ Password must contain at least one digit.")
        return False
    if not re.search(r"[!@#$%^&*(),.?\":{}|<>]", password):
        print("❌ Password must contain at least one special character (!@#$%^&*(),.?\":{}|<>).")
        return False
    return True

