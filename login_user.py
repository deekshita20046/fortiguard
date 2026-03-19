import psycopg2
import os
from security_utils import (
    check_password, generate_otp, send_otp_email,
    handle_failed_attempt, reset_failed_attempts, check_security_answer,
    MAX_TRIES_PER_STAGE, LOCKOUT_DURATION_MINUTES, OTP_VALIDITY_MINUTES
)
from datetime import datetime, timedelta
from dotenv import load_dotenv

load_dotenv() # Load environment variables

def get_db_connection():
    """Establishes and returns a database connection."""
    return psycopg2.connect(
        host=os.getenv("DB_HOST"),
        port=os.getenv("DB_PORT", "5432"),
        database=os.getenv("DB_NAME"),
        user=os.getenv("DB_USER"),
        password=os.getenv("DB_PASSWORD")
    )

def login_user():
    connection = None
    cursor = None
    try:
        connection = get_db_connection()
        cursor = connection.cursor()

        print("\n--- User Login ---")
        email = input("Enter your registered Email: ")

        cursor.execute("""
            SELECT password_hash, security_question, security_answer_hash,
                   failed_attempts, is_locked, lockout_time, otp_secret, otp_expiry_time
            FROM users
            WHERE email = %s
        """, (email,))
        result = cursor.fetchone()

        if result is None:
            print("❌ User not found. Please check your email or register a new account.")
            return

        stored_password_hash = result[0]
        security_question = result[1]
        stored_answer_hash = result[2]
        failed_attempts = result[3]
        is_locked = result[4]
        lockout_time = result[5]
        stored_otp_secret = result[6] # Current stored OTP
        stored_otp_expiry_time = result[7] # Current stored OTP expiry

        if is_locked:
            if lockout_time and (datetime.now() - lockout_time) > timedelta(minutes=LOCKOUT_DURATION_MINUTES):
                # Account can be auto-unlocked
                reset_failed_attempts(cursor, connection, email)
                print("🔓 Account auto-unlocked due to lockout time expiry. Please try again.")
                failed_attempts = 0 # Reset local counter
            else:
                remaining_lock_time = lockout_time + timedelta(minutes=LOCKOUT_DURATION_MINUTES) - datetime.now()
                minutes_remaining = int(remaining_lock_time.total_seconds() / 60) + 1
                print(f"❌ Account locked. Please try again in approximately {minutes_remaining} minutes.")
                return

        # --- Level 1: Password Authentication ---
        password_verified = False
        print("\n--- Level 1: Password Verification ---")
        for attempt in range(MAX_TRIES_PER_STAGE):
            password = input("Enter Password: ")
            if check_password(password, stored_password_hash):
                print("✅ Password verified.")
                password_verified = True
                reset_failed_attempts(cursor, connection, email) # Reset on success for this stage
                break
            else:
                failed_attempts = handle_failed_attempt(cursor, connection, email, failed_attempts)
                if failed_attempts >= MAX_TRIES_PER_STAGE:
                    print("❌ Maximum password attempts reached. Account locked.")
                    return # Account is locked or max attempts reached

        if not password_verified:
            return # Exit if password not verified and account locked

        # --- Level 2: Security Question Authentication ---
        security_answer_verified = False
        print(f"\n--- Level 2: Security Question Verification ---")
        print(f"Security Question: {security_question}")
        for attempt in range(MAX_TRIES_PER_STAGE):
            answer = input("Answer: ")
            if check_security_answer(answer, stored_answer_hash):
                print("✅ Security answer verified.")
                security_answer_verified = True
                reset_failed_attempts(cursor, connection, email) # Reset on success for this stage
                break
            else:
                failed_attempts = handle_failed_attempt(cursor, connection, email, failed_attempts)
                if failed_attempts >= MAX_TRIES_PER_STAGE:
                    print("❌ Maximum security answer attempts reached. Account locked.")
                    return # Account is locked or max attempts reached

        if not security_answer_verified:
            return # Exit if security answer not verified and account locked

        # --- Level 3: OTP Authentication ---
        print("\n--- Level 3: OTP Verification ---")
        otp_verified = False
        otp_resend_count = 0
        MAX_OTP_RESENDS = 2 # Allow 2 resends per login attempt (total 3 OTPs)

        while not otp_verified:
            # Generate new OTP, store it, and send it (only if it's the first time or after resend)
            if otp_resend_count == 0 or input("Do you want to resend OTP? (yes/no): ").lower() == 'yes':
                if otp_resend_count >= MAX_OTP_RESENDS + 1: # +1 for initial send
                    print("❌ Maximum OTP resend attempts reached. Please start login process again.")
                    break

                new_otp = generate_otp()
                otp_expiry = datetime.now() + timedelta(minutes=OTP_VALIDITY_MINUTES)

                cursor.execute("""
                    UPDATE users
                    SET otp_secret = %s, otp_expiry_time = %s
                    WHERE email = %s
                """, (new_otp, otp_expiry, email))
                connection.commit()

                if not send_otp_email(email, new_otp):
                    print("❌ Failed to send OTP. Please check email configuration and try again.")
                    return # Exit if OTP email can't be sent

                print(f"📧 OTP sent to your email. It is valid for {OTP_VALIDITY_MINUTES} minutes.")
                otp_resend_count += 1
            else:
                print("Exiting OTP verification.")
                break # User chose not to resend

            # OTP input and verification loop
            current_otp_attempts = 0 # Attempts for the current OTP
            for attempt in range(MAX_TRIES_PER_STAGE):
                entered_otp = input("Enter OTP: ")

                # Re-fetch latest OTP and expiry in case it was updated (e.g., by resend)
                cursor.execute("""
                    SELECT otp_secret, otp_expiry_time
                    FROM users
                    WHERE email = %s
                """, (email,))
                otp_data = cursor.fetchone()

                if otp_data:
                    current_otp_secret, current_otp_expiry_time = otp_data
                    if entered_otp == current_otp_secret and datetime.now() < current_otp_expiry_time:
                        print("✅ OTP verified.")
                        otp_verified = True
                        reset_failed_attempts(cursor, connection, email) # Reset on final success
                        break # Exit OTP attempt loop
                    elif datetime.now() >= current_otp_expiry_time:
                        print("❌ OTP expired. Please request a new OTP.")
                        current_otp_attempts = MAX_TRIES_PER_STAGE # Force exit current OTP attempts
                        break # Exit OTP attempt loop, will prompt for resend or exit
                    else:
                        current_otp_attempts += 1
                        print(f"❌ Incorrect OTP. You have {MAX_TRIES_PER_STAGE - current_otp_attempts} attempts remaining for this OTP.")
                        if current_otp_attempts >= MAX_TRIES_PER_STAGE:
                            print("❌ Maximum attempts for this OTP reached.")
                            break # Exit OTP attempt loop, will prompt for resend or exit
                else:
                    print("❌ No OTP found or issue retrieving OTP. Please try resending.")
                    current_otp_attempts = MAX_TRIES_PER_STAGE # Force exit
                    break # Exit OTP attempt loop

            if otp_verified:
                break # Exit while loop if OTP verified
            elif otp_resend_count > MAX_OTP_RESENDS:
                print("❌ Exceeded maximum OTP resend attempts. Please start login process again.")
                # Increment failed_attempts for the user if they consistently fail OTP
                handle_failed_attempt(cursor, connection, email, failed_attempts)
                return # Exit login process
            elif current_otp_attempts >= MAX_TRIES_PER_STAGE:
                # If max attempts for current OTP reached, loop to ask for resend
                continue # Continue while loop to prompt for resend

        if not otp_verified:
            print("❌ OTP verification failed. Login aborted.")
            return

        print("✅ Full authentication successful. Welcome to FortiGuard!")

    except psycopg2.OperationalError as e:
        print(f"❌ Database connection error: {e}. Please ensure the database is running and accessible.")
    except Exception as e:
        print(f"❌ An unexpected error occurred during login: {e}")
        # Consider logging the full traceback for debugging in a real app
        if connection:
            connection.rollback() # Rollback any pending transactions on error

    finally:
        if cursor:
            cursor.close()
        if connection:
            connection.close()

if __name__ == "__main__":
    login_user()

