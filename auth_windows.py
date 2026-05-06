"""
Authentication Windows for Firebase
Login and Register pages for the OSINT Tool
Uses a single window with switchable frames to avoid auto-close issues
"""

import tkinter as tk
from tkinter import ttk, messagebox
from firebase_auth import FirebaseAuthManager


class AuthWindow:
    """Single authentication window with switchable Login/Register frames"""

    def __init__(self, root, on_login_success, on_auth_cancelled=None):
        """
        Initialize authentication window

        Args:
            root: Parent window
            on_login_success: Callback function when login/registration succeeds
            on_auth_cancelled: Callback when user closes window without auth (optional)
        """
        self.root = root
        self.on_login_success = on_login_success
        self.on_auth_cancelled = on_auth_cancelled

        # Create auth window
        self.auth_window = tk.Toplevel(root)
        self.auth_window.title("Login - OSINT Footprint Gathering Tool")
        self.auth_window.geometry("500x550")
        self.auth_window.configure(bg='#2b2b2b')
        self.auth_window.resizable(False, False)

        # Center the window
        self.center_window()

        # Make window modal and ensure it stays on top
        try:
            self.auth_window.attributes('-topmost', True)
            # Only set transient if root is visible or mapped
            if root.winfo_viewable():
                self.auth_window.transient(root)
        except Exception:
            pass
            
        self.auth_window.grab_set()
        self.auth_window.focus_force()

        # Handle window close (X button)
        self.auth_window.protocol("WM_DELETE_WINDOW", self.handle_close)
        
        # Lift window to top
        self.auth_window.lift()

        # Container for switching frames
        self.container = tk.Frame(self.auth_window, bg='#2b2b2b')
        self.container.pack(fill=tk.BOTH, expand=True)

        # Show login frame by default
        self.show_login_frame()

    def center_window(self):
        """Center the window on screen"""
        self.auth_window.update_idletasks()
        width = 500
        height = 550
        x = (self.auth_window.winfo_screenwidth() // 2) - (width // 2)
        y = (self.auth_window.winfo_screenheight() // 2) - (height // 2)
        self.auth_window.geometry(f'{width}x{height}+{x}+{y}')

    def clear_container(self):
        """Remove all widgets from container"""
        for widget in self.container.winfo_children():
            widget.destroy()

    def show_login_frame(self):
        """Switch to login frame"""
        self.auth_window.title("Login - OSINT Footprint Gathering Tool")
        self.auth_window.geometry("500x450")
        self.center_window()
        self.clear_container()
        self._build_login_ui()

    def show_register_frame(self):
        """Switch to register frame"""
        self.auth_window.title("Register - OSINT Footprint Gathering Tool")
        self.auth_window.geometry("500x550")
        self.center_window()
        self.clear_container()
        self._build_register_ui()

    def handle_close(self):
        """Handle window close (X button)"""
        self.auth_window.destroy()
        if self.on_auth_cancelled:
            self.on_auth_cancelled()

    def _build_login_ui(self):
        """Build login UI elements"""
        main_frame = tk.Frame(self.container, bg='#2b2b2b', padx=40, pady=40)
        main_frame.pack(fill=tk.BOTH, expand=True)

        # Title
        tk.Label(
            main_frame,
            text="Login",
            font=('Segoe UI', 24, 'bold'),
            bg='#2b2b2b',
            fg='#ffffff'
        ).pack(pady=(0, 10))

        tk.Label(
            main_frame,
            text="OSINT Footprint Gathering Tool",
            font=('Segoe UI', 10),
            bg='#2b2b2b',
            fg='#aaaaaa'
        ).pack(pady=(0, 30))

        # Email field
        tk.Label(
            main_frame,
            text="Email",
            font=('Segoe UI', 10, 'bold'),
            bg='#2b2b2b',
            fg='#ffffff',
            anchor='w'
        ).pack(fill=tk.X, pady=(0, 5))

        self.login_email = tk.Entry(
            main_frame,
            font=('Segoe UI', 11),
            bg='#3c3c3c',
            fg='#ffffff',
            insertbackground='#ffffff',
            relief=tk.FLAT,
            bd=10,
            highlightthickness=1,
            highlightbackground='#555555',
            highlightcolor='#0078d4'
        )
        self.login_email.pack(fill=tk.X, pady=(0, 20))
        self.login_email.bind('<Return>', lambda e: self.login_password.focus())

        # Password field
        tk.Label(
            main_frame,
            text="Password",
            font=('Segoe UI', 10, 'bold'),
            bg='#2b2b2b',
            fg='#ffffff',
            anchor='w'
        ).pack(fill=tk.X, pady=(0, 5))

        self.login_password = tk.Entry(
            main_frame,
            font=('Segoe UI', 11),
            bg='#3c3c3c',
            fg='#ffffff',
            insertbackground='#ffffff',
            relief=tk.FLAT,
            bd=10,
            highlightthickness=1,
            highlightbackground='#555555',
            highlightcolor='#0078d4',
            show='*'
        )
        self.login_password.pack(fill=tk.X, pady=(0, 10))
        self.login_password.bind('<Return>', lambda e: self.handle_login())

        # Forgot password link
        forgot_link = tk.Label(
            main_frame,
            text="Forgot Password?",
            font=('Segoe UI', 9),
            bg='#2b2b2b',
            fg='#0078d4',
            cursor='hand2'
        )
        forgot_link.pack(anchor='w', pady=(0, 20))
        forgot_link.bind('<Button-1>', self.handle_forgot_password)

        # Login button
        tk.Button(
            main_frame,
            text="Login",
            font=('Segoe UI', 11, 'bold'),
            bg='#0078d4',
            fg='#ffffff',
            activebackground='#005a9e',
            activeforeground='#ffffff',
            relief=tk.FLAT,
            padx=20,
            pady=10,
            cursor='hand2',
            command=self.handle_login
        ).pack(fill=tk.X, pady=(0, 15))

        # Register link
        tk.Label(
            main_frame,
            text="Don't have an account?",
            font=('Segoe UI', 9),
            bg='#2b2b2b',
            fg='#aaaaaa'
        ).pack()

        register_link = tk.Label(
            main_frame,
            text="Register",
            font=('Segoe UI', 9, 'bold'),
            bg='#2b2b2b',
            fg='#0078d4',
            cursor='hand2'
        )
        register_link.pack()
        register_link.bind('<Button-1>', lambda e: self.show_register_frame())

        self.login_email.focus()

    def _build_register_ui(self):
        """Build register UI elements"""
        # Header for back button
        header_frame = tk.Frame(self.container, bg='#2b2b2b', padx=10, pady=10)
        header_frame.pack(fill=tk.X)

        tk.Button(
            header_frame,
            text="← Back",
            font=('Segoe UI', 9),
            bg='#2b2b2b',
            fg='#aaaaaa',
            activebackground='#3c3c3c',
            activeforeground='#ffffff',
            relief=tk.FLAT,
            cursor='hand2',
            command=self.show_login_frame
        ).pack(side=tk.LEFT)

        main_frame = tk.Frame(self.container, bg='#2b2b2b', padx=40, pady=10)
        main_frame.pack(fill=tk.BOTH, expand=True)

        # Title
        tk.Label(
            main_frame,
            text="Register",
            font=('Segoe UI', 24, 'bold'),
            bg='#2b2b2b',
            fg='#ffffff'
        ).pack(pady=(0, 10))

        tk.Label(
            main_frame,
            text="Create your account",
            font=('Segoe UI', 10),
            bg='#2b2b2b',
            fg='#aaaaaa'
        ).pack(pady=(0, 20))

        # Email field
        tk.Label(
            main_frame,
            text="Email",
            font=('Segoe UI', 10, 'bold'),
            bg='#2b2b2b',
            fg='#ffffff',
            anchor='w'
        ).pack(fill=tk.X, pady=(0, 5))

        self.reg_email = tk.Entry(
            main_frame,
            font=('Segoe UI', 11),
            bg='#3c3c3c',
            fg='#ffffff',
            insertbackground='#ffffff',
            relief=tk.FLAT,
            bd=10,
            highlightthickness=1,
            highlightbackground='#555555',
            highlightcolor='#0078d4'
        )
        self.reg_email.pack(fill=tk.X, pady=(0, 15))
        self.reg_email.bind('<Return>', lambda e: self.reg_password.focus())

        # Password field
        tk.Label(
            main_frame,
            text="Password",
            font=('Segoe UI', 10, 'bold'),
            bg='#2b2b2b',
            fg='#ffffff',
            anchor='w'
        ).pack(fill=tk.X, pady=(0, 5))

        self.reg_password = tk.Entry(
            main_frame,
            font=('Segoe UI', 11),
            bg='#3c3c3c',
            fg='#ffffff',
            insertbackground='#ffffff',
            relief=tk.FLAT,
            bd=10,
            highlightthickness=1,
            highlightbackground='#555555',
            highlightcolor='#0078d4',
            show='*'
        )
        self.reg_password.pack(fill=tk.X, pady=(0, 10))
        self.reg_password.bind('<Return>', lambda e: self.reg_confirm.focus())

        # Confirm password field
        tk.Label(
            main_frame,
            text="Confirm Password",
            font=('Segoe UI', 10, 'bold'),
            bg='#2b2b2b',
            fg='#ffffff',
            anchor='w'
        ).pack(fill=tk.X, pady=(0, 5))

        self.reg_confirm = tk.Entry(
            main_frame,
            font=('Segoe UI', 11),
            bg='#3c3c3c',
            fg='#ffffff',
            insertbackground='#ffffff',
            relief=tk.FLAT,
            bd=10,
            highlightthickness=1,
            highlightbackground='#555555',
            highlightcolor='#0078d4',
            show='*'
        )
        self.reg_confirm.pack(fill=tk.X, pady=(0, 15))
        self.reg_confirm.bind('<Return>', lambda e: self.handle_register())

        # Password requirements
        tk.Label(
            main_frame,
            text="Password must be at least 6 characters",
            font=('Segoe UI', 8),
            bg='#2b2b2b',
            fg='#888888',
            anchor='w'
        ).pack(fill=tk.X, pady=(0, 15))

        # Register button
        tk.Button(
            main_frame,
            text="Register",
            font=('Segoe UI', 11, 'bold'),
            bg='#0078d4',
            fg='#ffffff',
            activebackground='#005a9e',
            activeforeground='#ffffff',
            relief=tk.FLAT,
            padx=20,
            pady=10,
            cursor='hand2',
            command=self.handle_register
        ).pack(fill=tk.X, pady=(0, 15))

        # Action buttons frame for Login button
        action_frame = tk.Frame(main_frame, bg='#2b2b2b')
        action_frame.pack(fill=tk.X)

        tk.Label(
            action_frame,
            text="Already have an account?",
            font=('Segoe UI', 9),
            bg='#2b2b2b',
            fg='#aaaaaa'
        ).pack(side=tk.LEFT, padx=(0, 5))

        tk.Button(
            action_frame,
            text="Login",
            font=('Segoe UI', 9, 'bold'),
            bg='#2b2b2b',
            fg='#0078d4',
            activebackground='#2b2b2b',
            activeforeground='#005a9e',
            relief=tk.FLAT,
            cursor='hand2',
            padx=0,
            pady=0,
            command=self.show_login_frame
        ).pack(side=tk.LEFT)

        self.reg_email.focus()

    def handle_login(self):
        """Handle login button click"""
        email = self.login_email.get().strip()
        password = self.login_password.get()

        if not email or not password:
            messagebox.showwarning("Warning", "Please enter email and password")
            return

        try:
            user = FirebaseAuthManager.sign_in(email, password)
            self.auth_window.destroy()
            self.on_login_success(user)
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def handle_register(self):
        """Handle register button click"""
        email = self.reg_email.get().strip()
        password = self.reg_password.get()
        confirm_password = self.reg_confirm.get()

        if not email or not password or not confirm_password:
            messagebox.showwarning("Warning", "Please fill all fields")
            return

        if password != confirm_password:
            messagebox.showwarning("Warning", "Passwords do not match")
            return

        if len(password) < 6:
            messagebox.showwarning("Warning", "Password must be at least 6 characters")
            return

        try:
            user = FirebaseAuthManager.sign_up(email, password)
            messagebox.showinfo("Success", "Registration successful! You are now logged in.")
            self.auth_window.destroy()
            self.on_login_success(user)
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def handle_forgot_password(self, event):
        """Handle forgot password"""
        email = self.login_email.get().strip()

        if not email:
            messagebox.showwarning("Warning", "Please enter your email address")
            return

        try:
            FirebaseAuthManager.send_password_reset_email(email)
            messagebox.showinfo("Success", "Password reset email sent!")
        except Exception as e:
            messagebox.showerror("Error", str(e))


# Backward-compatible aliases
LoginWindow = AuthWindow
RegisterWindow = AuthWindow
