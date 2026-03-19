# main.py
# Removed direct psycopg2.connect here as it's handled within register_user.py and login_user.py
# and was unmanaged.

from register_user import register_user
from login_user import login_user

def main():
    """Main function to present authentication options."""
    while True: # Loop to allow multiple operations
        print("\n--- FortiGuard Authentication System ---")
        print("1. Register New User")
        print("2. Login Existing User")
        print("3. Exit")
        choice = input("Enter your choice: ")

        if choice == '1':
            register_user()
        elif choice == '2':
            login_user()
        elif choice == '3':
            print("Exiting FortiGuard. Goodbye!")
            break
        else:
            print("Invalid choice. Please enter 1, 2, or 3.")

if __name__ == "__main__":
    main()

