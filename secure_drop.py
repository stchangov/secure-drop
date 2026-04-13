import json
import os

import bcrypt
from Crypto.PublicKey import RSA


def register_user():
    # TODO: validate input length (max 50 chars)
    full_name = input("Enter Full Name: ")

    # TODO: validate email format
    email_address = input("Enter Email Address: ")

    password1 = input("Enter Password: ")
    password2 = input("Re-enter Password: ")

    while password1 != password2:
        print("Passwords do not match. Try again.")
        password1 = input("Enter Password: ")
        password2 = input("Re-enter Password: ")

    print()
    print("Passwords Match.")

    # Hash the password before storing
    hashed_pw = bcrypt.hashpw(password1.encode(), bcrypt.gensalt())

    # TODO: generate RSA key pair during registration for mutual authentication

    user_info = {
        "Name": full_name,
        "Email Address": email_address,
        "Password": hashed_pw.decode(),
    }
    with open("users.json", "w") as file:
        json.dump(user_info, file, indent=4)


def user_setup():
    answer = input("Do you want to register a new user (y/n)? ")
    if not answer or answer.lower() == "n":
        return

    register_user()
    print("User Registered.")


def main():
    if os.path.exists("users.json"):
        with open("users.json", "r") as file:
            data = json.load(file)
            if not data.get("Email Address"):
                print("No users are registered with this client.")
                user_setup()
                print("Exiting SecureDrop")
    else:
        print("No users are registered with this client.")
        user_setup()
        print("Exiting SecureDrop")


if __name__ == "__main__":
    main()
