import psycopg2
import os
from security_utils import hash_password, hash_security_answer, validate_email_format, validate_password_strength, SECURITY_QUESTIONS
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

def register_user():
    connection = None
    cursor = None
    try:
        connection = get_db_connection()
        cursor = connection.cursor()

        print("\n--- User Registration ---")

        # Email input with validation loop
        while True:
            email = input("Enter Email: ")
            if validate_email_format(email):
                # Check if email already exists
                cursor.execute("SELECT id FROM users WHERE email = %s", (email,))
                if cursor.fetchone():
                    print("❌ This email is already registered. Please use a different email or login.")
                else:
                    break
            else:
                print("Please enter a valid email address.")

        username = input("Enter Username: ")

        # Password input with strength validation loop
        while True:
            password = input("Enter Password: ")
            if validate_password_strength(password):
                break
            else:
                print("Please ensure your password meets the strength requirements.")

        phone_number = input("Enter Phone Number (optional): ")

        # Security Question selection
        print("\nChoose a security question:")
        for i, q in enumerate(SECURITY_QUESTIONS):
            print(f"{i+1}. {q}")

        selected_question_index = -1
        while not (0 <= selected_question_index < len(SECURITY_QUESTIONS)):
            try:
                choice = input(f"Enter the number of your chosen question (1-{len(SECURITY_QUESTIONS)}): ")
                selected_question_index = int(choice) - 1
                if not (0 <= selected_question_index < len(SECURITY_QUESTIONS)):
                    print("❌ Invalid choice. Please enter a number from the list.")
            except ValueError:
                print("❌ Invalid input. Please enter a number.")

        security_question = SECURITY_QUESTIONS[selected_question_index]
        security_answer = input("Enter Answer to Security Question: ")

        # Hash password and security answer
        hashed_password = hash_password(password)
        hashed_answer = hash_security_answer(security_answer)

        # Insert user into database
        cursor.execute("""
            INSERT INTO users (email, username, password_hash, phone_number, security_question, security_answer_hash)
            VALUES (%s, %s, %s, %s, %s, %s)
        """, (email, username, hashed_password, phone_number, security_question, hashed_answer))

        connection.commit()
        print("✅ User registered successfully!")

    except psycopg2.errors.UniqueViolation:
        print("❌ Error: An account with this email already exists. Please try logging in or using a different email.")
        if connection:
            connection.rollback() # Rollback in case of error
    except psycopg2.OperationalError as e:
        print(f"❌ Database connection error during registration: {e}. Please ensure the database is running and accessible.")
        if connection:
            connection.rollback()
    except Exception as e:
        print(f"❌ An unexpected error occurred during registration: {e}")
        if connection:
            connection.rollback()

    finally:
        if cursor:
            cursor.close()
        if connection:
            connection.close()

if __name__ == "__main__":
    register_user()

