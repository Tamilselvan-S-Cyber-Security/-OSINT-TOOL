"""
Firebase Authentication Module
Handles authentication with Firebase using REST API (requests)
Compatible with Python 3.13+ (no pyrebase4/gcloud dependency issues)
"""

import requests
import json

# Firebase Configuration
FIREBASE_CONFIG = {
    "apiKey": "AIzaSyAblxd8QSYf5yc3cNIjm9P89_wRIkhM09c",
    "authDomain": "osint-footprint-gathering.firebaseapp.com",
    "databaseURL": "https://osint-footprint-gathering-default-rtdb.firebaseio.com",
    "projectId": "osint-footprint-gathering",
    "storageBucket": "osint-footprint-gathering.firebasestorage.app",
    "messagingSenderId": "467051692641",
    "appId": "1:467051692641:web:b404d948261e8762f4a020",
    "measurementId": "G-1W35NHTGNT"
}

FIREBASE_API_KEY = FIREBASE_CONFIG["apiKey"]

# Firebase Auth REST API endpoints
FIREBASE_SIGN_IN_URL = f"https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key={FIREBASE_API_KEY}"
FIREBASE_SIGN_UP_URL = f"https://identitytoolkit.googleapis.com/v1/accounts:signUp?key={FIREBASE_API_KEY}"
FIREBASE_RESET_PASSWORD_URL = f"https://identitytoolkit.googleapis.com/v1/accounts:sendOobCode?key={FIREBASE_API_KEY}"
FIREBASE_GET_USER_URL = f"https://identitytoolkit.googleapis.com/v1/accounts:lookup?key={FIREBASE_API_KEY}"


class FirebaseAuthManager:
    """Manages Firebase Authentication operations via REST API"""

    _current_user = None

    @staticmethod
    def sign_in(email: str, password: str):
        """
        Sign in user with email and password

        Args:
            email: User's email address
            password: User's password

        Returns:
            User dict with idToken, email, etc. on success

        Raises:
            Exception: If authentication fails
        """
        try:
            payload = {
                "email": email,
                "password": password,
                "returnSecureToken": True
            }
            response = requests.post(FIREBASE_SIGN_IN_URL, json=payload)
            data = response.json()

            if response.status_code != 200:
                error_msg = data.get("error", {}).get("message", "Unknown error")
                friendly_errors = {
                    "EMAIL_NOT_FOUND": "No account found with this email",
                    "INVALID_PASSWORD": "Incorrect password",
                    "USER_DISABLED": "This account has been disabled",
                    "TOO_MANY_ATTEMPTS_TRY_LATER": "Too many attempts. Try again later",
                    "EMAIL_EXISTS": "An account already exists with this email",
                }
                raise Exception(friendly_errors.get(error_msg, f"Login failed: {error_msg}"))

            FirebaseAuthManager._current_user = data
            return data
        except requests.RequestException as e:
            raise Exception(f"Network error: {str(e)}")

    @staticmethod
    def sign_up(email: str, password: str):
        """
        Register new user with email and password

        Args:
            email: User's email address
            password: User's password

        Returns:
            User dict with idToken, email, etc. on success

        Raises:
            Exception: If registration fails
        """
        try:
            payload = {
                "email": email,
                "password": password,
                "returnSecureToken": True
            }
            response = requests.post(FIREBASE_SIGN_UP_URL, json=payload)
            data = response.json()

            if response.status_code != 200:
                error_msg = data.get("error", {}).get("message", "Unknown error")
                friendly_errors = {
                    "EMAIL_EXISTS": "An account already exists with this email",
                    "OPERATION_NOT_ALLOWED": "Registration is currently disabled",
                    "TOO_MANY_ATTEMPTS_TRY_LATER": "Too many attempts. Try again later",
                    "WEAK_PASSWORD": "Password is too weak (must be at least 6 characters)",
                }
                raise Exception(friendly_errors.get(error_msg, f"Registration failed: {error_msg}"))

            FirebaseAuthManager._current_user = data
            return data
        except requests.RequestException as e:
            raise Exception(f"Network error: {str(e)}")

    @staticmethod
    def sign_out():
        """Sign out current user"""
        FirebaseAuthManager._current_user = None

    @staticmethod
    def get_current_user():
        """
        Get current authenticated user

        Returns:
            User dict if authenticated, None otherwise
        """
        return FirebaseAuthManager._current_user

    @staticmethod
    def send_password_reset_email(email: str):
        """
        Send password reset email

        Args:
            email: User's email address

        Raises:
            Exception: If sending fails
        """
        try:
            payload = {
                "requestType": "PASSWORD_RESET",
                "email": email
            }
            response = requests.post(FIREBASE_RESET_PASSWORD_URL, json=payload)
            data = response.json()

            if response.status_code != 200:
                error_msg = data.get("error", {}).get("message", "Unknown error")
                raise Exception(f"Failed to send reset email: {error_msg}")
        except requests.RequestException as e:
            raise Exception(f"Network error: {str(e)}")


class FirebaseDatabaseManager:
    """Manages Firebase Realtime Database operations via REST API"""

    DATABASE_URL = FIREBASE_CONFIG.get("databaseURL", "").rstrip("/")

    @staticmethod
    def save_analysis(user_id: str, analysis_data: dict):
        """
        Save analysis results to Firebase Realtime Database

        Args:
            user_id: The localId of the authenticated user
            analysis_data: The results to save

        Returns:
            The response data from Firebase

        Raises:
            Exception: If saving fails
        """
        if not FirebaseDatabaseManager.DATABASE_URL:
            raise Exception("Database URL not configured")

        try:
            # Add timestamp if not present
            if "timestamp" not in analysis_data:
                from datetime import datetime
                analysis_data["timestamp"] = datetime.now().isoformat()

            # Using user_id as part of the path for security/organization
            # We'll use idToken for authentication if available
            user = FirebaseAuthManager.get_current_user()
            auth_token = user.get("idToken") if user else None
            
            url = f"{FirebaseDatabaseManager.DATABASE_URL}/users/{user_id}/analyses.json"
            if auth_token:
                url += f"?auth={auth_token}"

            response = requests.post(url, json=analysis_data)
            data = response.json()

            if response.status_code != 200:
                error_msg = data.get("error", "Unknown database error")
                raise Exception(f"Database error: {error_msg}")

            return data
        except requests.RequestException as e:
            raise Exception(f"Network error: {str(e)}")

    @staticmethod
    def get_analyses(user_id: str):
        """
        Get all analysis results for a user

        Args:
            user_id: The localId of the authenticated user

        Returns:
            Dict of analysis results

        Raises:
            Exception: If retrieval fails
        """
        if not FirebaseDatabaseManager.DATABASE_URL:
            raise Exception("Database URL not configured")

        try:
            user = FirebaseAuthManager.get_current_user()
            auth_token = user.get("idToken") if user else None
            
            url = f"{FirebaseDatabaseManager.DATABASE_URL}/users/{user_id}/analyses.json"
            if auth_token:
                url += f"?auth={auth_token}"

            response = requests.get(url)
            data = response.json()

            if response.status_code != 200:
                error_msg = data.get("error", "Unknown database error")
                raise Exception(f"Database error: {error_msg}")

            return data or {}
        except requests.RequestException as e:
            raise Exception(f"Network error: {str(e)}")
