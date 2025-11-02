import sqlite3
import hashlib
import os
import re
import secrets
import logging
from datetime import datetime, timedelta
from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from cryptography.fernet import Fernet
import json
import random

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024
app.config['UPLOAD_FOLDER'] = 'quantumtrade_uploads'
app.config['ALLOWED_EXTENSIONS'] = {'pdf', 'png', 'jpg', 'jpeg'}
app.config['BLOCKED_EXTENSIONS'] = {'exe', 'bat', 'com', 'scr', 'pif', 'msi', 'jar', 'js', 'vbs', 'ps1', 'sh', 'cmd', 'app', 'deb', 'dmg', 'pkg', 'rpm'}

# Initialize logging for audit trail
logging.basicConfig(
    filename='quantumtrade_security_audit.log',
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)

# Database configuration
DATABASE = 'quantumtrade.db'

# Encryption key management
def init_encryption_key():
    key_file = 'quantumtrade_encryption.key'
    if not os.path.exists(key_file):
        key = Fernet.generate_key()
        with open(key_file, 'wb') as f:
            f.write(key)
    with open(key_file, 'rb') as f:
        return Fernet(f.read())

cipher = init_encryption_key()

# Database initialization
def init_database():
    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()
    
    # Users table with security features
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            user_id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            full_name TEXT NOT NULL,
            phone TEXT,
            address TEXT,
            encrypted_ssn TEXT,
            account_number TEXT UNIQUE NOT NULL,
            balance REAL DEFAULT 0.0,
            is_active BOOLEAN DEFAULT 1,
            failed_login_attempts INTEGER DEFAULT 0,
            locked_until TIMESTAMP NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_login TIMESTAMP
        )
    ''')
    
    # Transactions table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS transactions (
            transaction_id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            transaction_type TEXT NOT NULL,
            amount REAL NOT NULL,
            recipient_account TEXT,
            description TEXT,
            encrypted_notes TEXT,
            balance_after REAL NOT NULL,
            transaction_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            ip_address TEXT,
            FOREIGN KEY (user_id) REFERENCES users(user_id)
        )
    ''')
    
    # Audit logs table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS audit_logs (
            log_id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            action TEXT NOT NULL,
            details TEXT,
            ip_address TEXT,
            user_agent TEXT,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    
    # Session tracking
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS active_sessions (
            session_id TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_activity TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            ip_address TEXT,
            FOREIGN KEY (user_id) REFERENCES users(user_id)
        )
    ''')
    
    # File uploads tracking
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS uploaded_files (
            file_id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            filename TEXT NOT NULL,
            file_size INTEGER NOT NULL,
            upload_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(user_id)
        )
    ''')
    
    # Add tasks table for simple user task management
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS tasks (
            task_id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            description TEXT,
            is_completed BOOLEAN DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(user_id)
        )
    ''')
    
    conn.commit()
    conn.close()

# Security utility functions
def validate_password_strength(password):
    """Enforce strong password rules"""
    if len(password) < 8:
        return False, "Password must be at least 8 characters long"
    if not re.search(r'[A-Z]', password):
        return False, "Password must contain at least one uppercase letter"
    if not re.search(r'[a-z]', password):
        return False, "Password must contain at least one lowercase letter"
    if not re.search(r'\d', password):
        return False, "Password must contain at least one digit"
    if not re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
        return False, "Password must contain at least one special character"
    return True, "Password is strong"

def sanitize_input(input_string):
    """Sanitize input to prevent XSS and injection attacks"""
    if not input_string:
        return ""
    # Remove potentially dangerous characters
    sanitized = re.sub(r'[<>"\'/]', '', str(input_string))
    sanitized = sanitized.strip()
    # Additional validation for SQL injection patterns
    if re.search(r'(--|;|\'|\"|\bOR\b|\bAND\b|\bUNION\b|\bSELECT\b|\bDROP\b|\bINSERT\b|\bUPDATE\b|\bDELETE\b)', 
                 sanitized, re.IGNORECASE):
        return ""
    return sanitized

def validate_email(email):
    """Validate email format"""
    pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    return re.match(pattern, email) is not None

def validate_numeric_input(value, min_val=0, max_val=None):
    """Validate numeric input with range checks"""
    try:
        num_val = float(value)
        if num_val < min_val:
            return False, f"Value must be at least {min_val}"
        if max_val and num_val > max_val:
            return False, f"Value must not exceed {max_val}"
        return True, num_val
    except (ValueError, TypeError):
        return False, "Invalid numeric value"

def encrypt_data(data):
    """Encrypt sensitive data"""
    if not data:
        return ""
    return cipher.encrypt(data.encode()).decode()

def decrypt_data(encrypted_data):
    """Decrypt sensitive data"""
    if not encrypted_data:
        return ""
    try:
        return cipher.decrypt(encrypted_data.encode()).decode()
    except:
        return "[Decryption Error]"

def log_audit(user_id, action, details, ip_address=None):
    """Log security-relevant actions"""
    try:
        conn = sqlite3.connect(DATABASE)
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO audit_logs (user_id, action, details, ip_address)
            VALUES (?, ?, ?, ?)
        ''', (user_id, action, details, ip_address))
        conn.commit()
        conn.close()
        
        # Also log to file
        logging.info(f"User {user_id}: {action} - {details} - IP: {ip_address}")
    except Exception as e:
        logging.error(f"Audit logging failed: {str(e)}")

def check_session_timeout():
    """Check if session has timed out (5 minute timeout)"""
    if 'last_activity' in session:
        last_activity = datetime.fromisoformat(session['last_activity'])
        if datetime.now() - last_activity > timedelta(minutes=5):
            return True
    return False

def update_session_activity():
    """Update last activity timestamp"""
    session['last_activity'] = datetime.now().isoformat()

def allowed_file(filename):
    """Check if file extension is allowed and not blocked"""
    if '.' not in filename:
        return False
        
    extension = filename.rsplit('.', 1)[1].lower()
    
    # Block dangerous file types
    if extension in app.config['BLOCKED_EXTENSIONS']:
        return False
        
    # Only allow safe file types
    return extension in app.config['ALLOWED_EXTENSIONS']

def is_safe_filename(filename):
    """Additional security check for filename"""
    # Remove path traversal attempts
    if '..' in filename or '/' in filename or '\\' in filename:
        return False
    
    # Check for suspicious patterns
    suspicious_patterns = ['script', 'autorun', 'desktop.ini', 'thumbs.db', 'payload', 'malware']
    filename_lower = filename.lower()
    
    for pattern in suspicious_patterns:
        if pattern in filename_lower:
            return False
    
    return True

# Before request handler for session management
@app.before_request
def before_request():
    if request.endpoint not in ['login', 'register', 'static'] and 'user_id' in session:
        if check_session_timeout():
            user_id = session.get('user_id')
            log_audit(user_id, 'SESSION_TIMEOUT', 'Session expired due to inactivity', 
                     request.remote_addr)
            session.clear()
            flash('Session expired due to inactivity. Please login again.', 'warning')
            return redirect(url_for('login'))
        update_session_activity()

# Routes
@app.route('/')
def index():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        try:
            # Simplified registration - only email and password
            email = sanitize_input(request.form.get('email', ''))
            password = request.form.get('password', '')
            confirm_password = request.form.get('confirm_password', '')
            
            # Input validation
            if not validate_email(email):
                flash('Invalid email format', 'error')
                return render_template('fintech_register.html')
            
            # Password validation
            is_valid, message = validate_password_strength(password)
            if not is_valid:
                flash(message, 'error')
                return render_template('fintech_register.html')
            
            if password != confirm_password:
                flash('Passwords do not match', 'error')
                return render_template('fintech_register.html')
            
            # Check for duplicate user (by email)
            conn = sqlite3.connect(DATABASE)
            cursor = conn.cursor()
            cursor.execute('SELECT user_id FROM users WHERE email = ?', (email,))
            if cursor.fetchone():
                flash('Email already exists', 'error')
                conn.close()
                return render_template('fintech_register.html')
            
            # Create user with minimal info
            password_hash = generate_password_hash(password)
            account_number = f"QT{secrets.randbelow(1000000000):09d}"
            
            cursor.execute('''
                INSERT INTO users (username, email, password_hash, full_name, phone, 
                                 address, encrypted_ssn, account_number, balance)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (email, email, password_hash, email.split('@')[0], None, None, None, account_number, 10000.0))
            
            user_id = cursor.lastrowid
            conn.commit()
            conn.close()
            
            log_audit(user_id, 'USER_REGISTERED', 
                     f'New user registered: {email}', request.remote_addr)
            
            flash('Registration successful! Your initial portfolio value is $10,000.00. Please login.', 'success')
            return redirect(url_for('login'))
            
        except Exception as e:
            logging.error(f"Registration error: {str(e)}")
            flash('Registration failed. Please try again.', 'error')
    
    return render_template('fintech_register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        try:
            # Changed from username to email
            email = sanitize_input(request.form.get('email', ''))
            password = request.form.get('password', '')
            
            if not email or not password:
                flash('Email and password are required', 'error')
                return render_template('fintech_login.html')
            
            conn = sqlite3.connect(DATABASE)
            cursor = conn.cursor()
            
            cursor.execute('''
                SELECT user_id, email, password_hash, failed_login_attempts, 
                       locked_until, is_active
                FROM users WHERE email = ?
            ''', (email,))
            user = cursor.fetchone()
            
            if not user:
                log_audit(None, 'LOGIN_FAILED', 
                         f'Failed login attempt for non-existent user: {email}', 
                         request.remote_addr)
                flash('Invalid email or password', 'error')
                return render_template('fintech_login.html')
            
            user_id, db_email, password_hash, failed_attempts, locked_until, is_active = user
            
            # Check if account is locked
            if locked_until:
                locked_until_dt = datetime.fromisoformat(locked_until)
                if datetime.now() < locked_until_dt:
                    remaining = (locked_until_dt - datetime.now()).seconds // 60
                    flash(f'Account is locked. Try again in {remaining} minutes.', 'error')
                    return render_template('fintech_login.html')
                else:
                    # Unlock account
                    cursor.execute('''
                        UPDATE users SET locked_until = NULL, failed_login_attempts = 0
                        WHERE user_id = ?
                    ''', (user_id,))
                    conn.commit()
            
            # Check if account is active
            if not is_active:
                flash('Account is deactivated. Contact support.', 'error')
                return render_template('fintech_login.html')
            
            # Verify password
            if check_password_hash(password_hash, password):
                # Successful login
                cursor.execute('''
                    UPDATE users 
                    SET last_login = ?, failed_login_attempts = 0, locked_until = NULL
                    WHERE user_id = ?
                ''', (datetime.now(), user_id))
                conn.commit()
                
                session['user_id'] = user_id
                session['username'] = db_email  # Now stores email
                update_session_activity()
                
                log_audit(user_id, 'LOGIN_SUCCESS', 'User logged in successfully', 
                         request.remote_addr)
                flash('Login successful!', 'success')
                return redirect(url_for('dashboard'))
            else:
                # Failed login
                failed_attempts += 1
                if failed_attempts >= 5:
                    # Lock account for 15 minutes
                    locked_until = datetime.now() + timedelta(minutes=15)
                    cursor.execute('''
                        UPDATE users 
                        SET failed_login_attempts = ?, locked_until = ?
                        WHERE user_id = ?
                    ''', (failed_attempts, locked_until, user_id))
                    flash('Account locked due to multiple failed attempts. Try again in 15 minutes.', 'error')
                else:
                    cursor.execute('''
                        UPDATE users SET failed_login_attempts = ?
                        WHERE user_id = ?
                    ''', (failed_attempts, user_id))
                    remaining = 5 - failed_attempts
                    flash(f'Invalid password. {remaining} attempts remaining.', 'error')
                
                conn.commit()
                log_audit(user_id, 'LOGIN_FAILED', f'Failed login attempt {failed_attempts}', 
                         request.remote_addr)
            
            conn.close()
            
        except Exception as e:
            logging.error(f"Login error: {str(e)}")
            flash('Login failed. Please try again.', 'error')
    
    return render_template('fintech_login.html')

@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        flash('Please login to access dashboard', 'warning')
        return redirect(url_for('login'))
    
    try:
        conn = sqlite3.connect(DATABASE)
        cursor = conn.cursor()
        
        # Get user info
        cursor.execute('''
            SELECT username, full_name, email, account_number, balance
            FROM users WHERE user_id = ?
        ''', (session['user_id'],))
        user = cursor.fetchone()
        
        # Get recent transactions
        cursor.execute('''
            SELECT transaction_type, amount, recipient_account, description, 
                   transaction_date, balance_after
            FROM transactions
            WHERE user_id = ?
            ORDER BY transaction_date DESC
            LIMIT 10
        ''', (session['user_id'],))
        transactions = cursor.fetchall()
        
        conn.close()
        
        log_audit(session['user_id'], 'DASHBOARD_ACCESS', 'User accessed dashboard', 
                 request.remote_addr)
        
        return render_template('fintech_dashboard.html', 
                             user=user, transactions=transactions)
    except Exception as e:
        logging.error(f"Dashboard error: {str(e)}")
        flash('Error loading dashboard', 'error')
        return redirect(url_for('login'))

@app.route('/transaction', methods=['GET', 'POST'])
def transaction():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    if request.method == 'POST':
        try:
            transaction_type = sanitize_input(request.form.get('transaction_type', ''))
            amount_str = request.form.get('amount', '')
            recipient = sanitize_input(request.form.get('recipient_account', ''))
            description = sanitize_input(request.form.get('description', ''))
            notes = request.form.get('notes', '')
            
            # Validate transaction type
            if transaction_type not in ['deposit', 'withdrawal', 'transfer']:
                flash('Invalid transaction type', 'error')
                return render_template('fintech_transaction.html')
            
            # Validate amount
            is_valid, amount = validate_numeric_input(amount_str, min_val=0.01, max_val=1000000)
            if not is_valid:
                flash(f'Invalid amount: {amount}', 'error')
                return render_template('fintech_transaction.html')
            
            # Validate description length
            if len(description) > 200:
                flash('Description too long (max 200 characters)', 'error')
                return render_template('fintech_transaction.html')
            
            # Encrypt notes
            encrypted_notes = encrypt_data(notes) if notes else ''
            
            conn = sqlite3.connect(DATABASE)
            cursor = conn.cursor()
            
            # Get current balance
            cursor.execute('SELECT balance FROM users WHERE user_id = ?', 
                          (session['user_id'],))
            current_balance = cursor.fetchone()[0]
            
            # Process transaction
            if transaction_type == 'deposit':
                new_balance = current_balance + amount
            elif transaction_type == 'withdrawal':
                if current_balance >= amount:
                    new_balance = current_balance - amount
                else:
                    flash('Insufficient funds', 'error')
                    conn.close()
                    return render_template('fintech_transaction.html')
            elif transaction_type == 'transfer':
                if not recipient:
                    flash('Recipient account required for transfer', 'error')
                    conn.close()
                    return render_template('fintech_transaction.html')
                if current_balance >= amount:
                    new_balance = current_balance - amount
                else:
                    flash('Insufficient funds', 'error')
                    conn.close()
                    return render_template('fintech_transaction.html')
            else:
                new_balance = current_balance
            
            # Update balance
            cursor.execute('UPDATE users SET balance = ? WHERE user_id = ?', 
                          (new_balance, session['user_id']))
            
            # Record transaction
            cursor.execute('''
                INSERT INTO transactions 
                (user_id, transaction_type, amount, recipient_account, description, 
                 encrypted_notes, balance_after, ip_address)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ''', (session['user_id'], transaction_type, amount, recipient, description, 
                  encrypted_notes, new_balance, request.remote_addr))
            
            conn.commit()
            conn.close()
            
            log_audit(session['user_id'], 'TRANSACTION_COMPLETED', 
                     f'{transaction_type.title()} of ${amount:.2f}', request.remote_addr)
            
            flash(f'{transaction_type.title()} of ${amount:.2f} completed successfully!', 'success')
            return redirect(url_for('dashboard'))
            
        except Exception as e:
            logging.error(f"Transaction error: {str(e)}")
            flash('Transaction failed. Please try again.', 'error')
    
    return render_template('fintech_transaction.html')

@app.route('/profile', methods=['GET', 'POST'])
def profile():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    if request.method == 'POST':
        try:
            full_name = sanitize_input(request.form.get('full_name', ''))
            phone = sanitize_input(request.form.get('phone', ''))
            address = sanitize_input(request.form.get('address', ''))
            ssn = request.form.get('ssn', '')
            
            # Validate inputs
            if full_name and len(full_name) > 100:
                flash('Full name too long', 'error')
                return redirect(url_for('profile'))
            
            if phone and not re.match(r'^\+?[\d\s\-\(\)]{10,15}$', phone):
                flash('Invalid phone number format', 'error')
                return redirect(url_for('profile'))
            
            if address and len(address) > 200:
                flash('Address too long', 'error')
                return redirect(url_for('profile'))
            
            # Encrypt SSN if provided
            encrypted_ssn = encrypt_data(ssn) if ssn else None
            
            conn = sqlite3.connect(DATABASE)
            cursor = conn.cursor()
            
            if encrypted_ssn:
                cursor.execute('''
                    UPDATE users 
                    SET full_name = ?, phone = ?, address = ?, encrypted_ssn = ?
                    WHERE user_id = ?
                ''', (full_name, phone, address, encrypted_ssn, session['user_id']))
            else:
                cursor.execute('''
                    UPDATE users 
                    SET full_name = ?, phone = ?, address = ?
                    WHERE user_id = ?
                ''', (full_name, phone, address, session['user_id']))
            
            conn.commit()
            conn.close()
            
            log_audit(session['user_id'], 'PROFILE_UPDATED', 'User profile updated', 
                     request.remote_addr)
            flash('Profile updated successfully!', 'success')
            
        except Exception as e:
            logging.error(f"Profile update error: {str(e)}")
            flash('Profile update failed. Please try again.', 'error')
    
    # Load profile data
    try:
        conn = sqlite3.connect(DATABASE)
        cursor = conn.cursor()
        cursor.execute('''
            SELECT full_name, email, phone, address, encrypted_ssn, account_number, balance
            FROM users WHERE user_id = ?
        ''', (session['user_id'],))
        user_data = cursor.fetchone()
        conn.close()
        
        if user_data:
            full_name, email, phone, address, encrypted_ssn, account_number, balance = user_data
            # Decrypt SSN for display (masked)
            ssn = decrypt_data(encrypted_ssn) if encrypted_ssn else ''
            if ssn and len(ssn) >= 4:
                ssn = 'XXX-XX-' + ssn[-4:]
        else:
            full_name = email = phone = address = ssn = account_number = ''
            balance = 0.0
            
        return render_template('fintech_profile.html', 
                             full_name=full_name, email=email, phone=phone, 
                             address=address, ssn=ssn, account_number=account_number,
                             balance=balance)
    except Exception as e:
        logging.error(f"Profile load error: {str(e)}")
        return render_template('fintech_profile.html')

@app.route('/upload', methods=['GET', 'POST'])
def upload_file():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    if request.method == 'POST':
        try:
            if 'file' not in request.files:
                flash('No file selected', 'error')
                return render_template('fintech_upload.html')
            
            file = request.files['file']
            if file.filename == '':
                flash('No file selected', 'error')
                return render_template('fintech_upload.html')
            
            # Enhanced security checks
            if not is_safe_filename(file.filename):
                flash('Invalid filename. File may contain malicious content.', 'error')
                log_audit(session['user_id'], 'FILE_UPLOAD_BLOCKED', 
                         f'Blocked unsafe filename: {file.filename}', request.remote_addr)
                return render_template('fintech_upload.html')
            
            if file and allowed_file(file.filename):
                # Get file extension for additional validation
                extension = file.filename.rsplit('.', 1)[1].lower()
                
                # Double-check against blocked extensions
                if extension in app.config['BLOCKED_EXTENSIONS']:
                    flash('This file type is not allowed for security reasons.', 'error')
                    log_audit(session['user_id'], 'FILE_UPLOAD_BLOCKED', 
                             f'Blocked dangerous file type: {file.filename}', request.remote_addr)
                    return render_template('fintech_upload.html')
                
                filename = secure_filename(file.filename)
                timestamp = datetime.now().strftime('%Y%m%d_%H%M%S_')
                filename = timestamp + filename
                
                # Check file size
                file.seek(0, os.SEEK_END)
                file_size = file.tell()
                file.seek(0)
                
                if file_size > app.config['MAX_CONTENT_LENGTH']:
                    flash('File too large (max 16MB)', 'error')
                    return render_template('fintech_upload.html')
                
                # Additional check for zero-byte files
                if file_size == 0:
                    flash('File is empty. Please select a valid file.', 'error')
                    return render_template('fintech_upload.html')
                
                # Read first few bytes to check for executable signatures
                file_content = file.read(512)
                file.seek(0)
                
                # Check for common executable signatures
                exe_signatures = [
                    b'MZ',  # DOS/Windows executable
                    b'\x7fELF',  # Linux executable
                    b'\xca\xfe\xba\xbe',  # Mach-O (macOS)
                    b'\xfe\xed\xfa\xce',  # Mach-O (macOS)
                    b'PK\x03\x04',  # ZIP (could contain executables)
                ]
                
                for signature in exe_signatures:
                    if file_content.startswith(signature):
                        flash('File appears to be executable or compressed. Not allowed for security.', 'error')
                        log_audit(session['user_id'], 'FILE_UPLOAD_BLOCKED', 
                                 f'Blocked file with executable signature: {file.filename}', request.remote_addr)
                        return render_template('fintech_upload.html')
                
                # Create upload directory if not exists
                os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
                file_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
                
                # Save file
                file.save(file_path)
                
                # Record in database
                conn = sqlite3.connect(DATABASE)
                cursor = conn.cursor()
                cursor.execute('''
                    INSERT INTO uploaded_files (user_id, filename, file_size)
                    VALUES (?, ?, ?)
                ''', (session['user_id'], filename, file_size))
                conn.commit()
                conn.close()
                
                log_audit(session['user_id'], 'FILE_UPLOADED', 
                         f'File uploaded successfully: {filename} ({file_size} bytes)', request.remote_addr)
                flash(f'File {file.filename} uploaded successfully!', 'success')
            else:
                flash('Invalid file type. Allowed: PDF, PNG, JPG, JPEG only', 'error')
                log_audit(session['user_id'], 'FILE_UPLOAD_REJECTED', 
                         f'Rejected invalid file type: {file.filename}', request.remote_addr)
                
        except Exception as e:
            logging.error(f"File upload error: {str(e)}")
            flash('Upload failed. Please try again.', 'error')
    
    return render_template('fintech_upload.html')

@app.route('/audit')
def audit_logs():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    try:
        # Initialize default values
        logs_list = []
        balance = 0.0
        
        conn = sqlite3.connect(DATABASE)
        cursor = conn.cursor()
        
        # First, ensure we have audit logs data - create some if empty
        cursor.execute('SELECT COUNT(*) FROM audit_logs WHERE user_id = ?', (session['user_id'],))
        log_count = cursor.fetchone()[0]
        
        if log_count == 0:
            # Create initial audit log entries
            log_audit(session['user_id'], 'AUDIT_FIRST_ACCESS', 'First time accessing audit logs', request.remote_addr)
        
        # Get all audit logs for the user
        cursor.execute('''SELECT action, details, ip_address, timestamp FROM audit_logs 
                       WHERE user_id = ? ORDER BY timestamp DESC LIMIT 100''', (session['user_id'],))
        logs = cursor.fetchall()
        
        # Convert logs to list format for template compatibility
        if logs:
            for log in logs:
                # Safely handle the timestamp formatting
                timestamp = log[3]
                if timestamp:
                    try:
                        # Convert timestamp to string if it's not already
                        timestamp_str = str(timestamp)
                        # Format to show date and time without seconds
                        if len(timestamp_str) >= 19:
                            formatted_time = timestamp_str[:19]
                        else:
                            formatted_time = timestamp_str
                    except:
                        formatted_time = str(timestamp)
                else:
                    formatted_time = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
                
                logs_list.append([
                    str(log[0]) if log[0] else 'UNKNOWN',
                    str(log[1]) if log[1] else 'No details available',
                    str(log[2]) if log[2] else '127.0.0.1',
                    formatted_time
                ])
        
        # Get user balance
        cursor.execute('SELECT balance FROM users WHERE user_id = ?', (session['user_id'],))
        balance_row = cursor.fetchone()
        if balance_row:
            balance = float(balance_row[0])
        
        conn.close()
        
        # Log this access
        log_audit(session['user_id'], 'AUDIT_ACCESSED', 'User viewed activity logs', request.remote_addr)
        
        return render_template('fintech_audit.html', logs=logs_list, user_balance=balance)
                         
    except Exception as e:
        logging.error(f"Audit logs error: {str(e)}", exc_info=True)
        flash('Unable to load activity logs. Please try again later.', 'error')
        return redirect(url_for('dashboard'))

# New Task routes (list/create/delete)
@app.route('/tasks', methods=['GET', 'POST'])
def tasks():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    try:
        conn = sqlite3.connect(DATABASE)
        cursor = conn.cursor()
        if request.method == 'POST':
            title = sanitize_input(request.form.get('title', ''))
            description = sanitize_input(request.form.get('description', ''))
            if not title:
                flash('Task title is required', 'error')
                return redirect(url_for('tasks'))
            cursor.execute('''
                INSERT INTO tasks (user_id, title, description)
                VALUES (?, ?, ?)
            ''', (session['user_id'], title, description))
            conn.commit()
            log_audit(session['user_id'], 'TASK_CREATED', f'Task created: {title}', request.remote_addr)
            flash('Task added', 'success')
            conn.close()
            return redirect(url_for('tasks'))
        # GET
        cursor.execute('''
            SELECT task_id, title, description, is_completed, created_at
            FROM tasks
            WHERE user_id = ?
            ORDER BY created_at DESC
        ''', (session['user_id'],))
        tasks_list = cursor.fetchall()
        conn.close()
        log_audit(session['user_id'], 'TASKS_VIEWED', 'User viewed tasks', request.remote_addr)
        return render_template('fintech_tasks.html', tasks=tasks_list)
    except Exception as e:
        logging.error(f"Tasks error: {str(e)}")
        flash('Error loading tasks', 'error')
        return redirect(url_for('dashboard'))

@app.route('/tasks/delete/<int:task_id>', methods=['POST'])
def delete_task(task_id):
    if 'user_id' not in session:
        return redirect(url_for('login'))
    try:
        conn = sqlite3.connect(DATABASE)
        cursor = conn.cursor()
        cursor.execute('SELECT user_id, title FROM tasks WHERE task_id = ?', (task_id,))
        row = cursor.fetchone()
        if not row or row[0] != session['user_id']:
            conn.close()
            flash('Task not found or access denied', 'error')
            return redirect(url_for('tasks'))
        title = row[1]
        cursor.execute('DELETE FROM tasks WHERE task_id = ?', (task_id,))
        conn.commit()
        conn.close()
        log_audit(session['user_id'], 'TASK_DELETED', f'Task deleted: {title}', request.remote_addr)
        flash('Task deleted', 'success')
    except Exception as e:
        logging.error(f"Delete task error: {str(e)}")
        flash('Could not delete task', 'error')
    return redirect(url_for('tasks'))

@app.route('/portfolio_optimizer')
def portfolio_optimizer():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    # Simulate quantum portfolio optimization
    assets = ['BTC', 'ETH', 'ADA', 'SOL', 'DOT', 'LINK', 'UNI', 'AAVE']
    allocations = {}
    total = 100
    
    for asset in assets[:-1]:
        allocation = random.randint(5, 25)
        allocations[asset] = allocation
        total -= allocation
    
    allocations[assets[-1]] = total
    
    # Mock performance data
    performance = {
        'expected_return': round(random.uniform(15, 35), 2),
        'volatility': round(random.uniform(20, 40), 2),
        'sharpe_ratio': round(random.uniform(0.5, 1.2), 2),
        'max_drawdown': round(random.uniform(15, 30), 2)
    }
    
    log_audit(session['user_id'], 'PORTFOLIO_OPTIMIZER_ACCESSED', 'User accessed quantum portfolio optimizer', request.remote_addr)
    
    return render_template('fintech_portfolio_optimizer.html', 
                         allocations=allocations, performance=performance)

@app.route('/ai_predictions')
def ai_predictions():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    # Simulate AI market predictions
    predictions = []
    assets = ['BTC', 'ETH', 'ADA', 'SOL', 'DOT', 'LINK', 'UNI', 'AAVE']
    
    for asset in assets:
        prediction = {
            'asset': asset,
            'current_price': round(random.uniform(100, 50000), 2),
            'predicted_price': round(random.uniform(100, 50000), 2),
            'confidence': round(random.uniform(65, 95), 1),
            'signal': random.choice(['BUY', 'SELL', 'HOLD']),
            'timeframe': '24h'
        }
        predictions.append(prediction)
    
    log_audit(session['user_id'], 'AI_PREDICTIONS_ACCESSED', 'User accessed AI market predictions', request.remote_addr)
    
    return render_template('fintech_ai_predictions.html', predictions=predictions)

@app.route('/market_scanner')
def market_scanner():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    # Simulate market scanning
    opportunities = []
    for i in range(10):
        opportunity = {
            'asset': f'ASSET{i+1}',
            'price': round(random.uniform(10, 1000), 2),
            'change_24h': round(random.uniform(-20, 30), 2),
            'volume': round(random.uniform(1000000, 100000000), 0),
            'signal_strength': round(random.uniform(60, 100), 1),
            'trend': random.choice(['BULLISH', 'BEARISH', 'NEUTRAL'])
        }
        opportunities.append(opportunity)
    
    log_audit(session['user_id'], 'MARKET_SCANNER_ACCESSED', 'User accessed quantum market scanner', request.remote_addr)
    
    return render_template('fintech_market_scanner.html', opportunities=opportunities)

@app.route('/risk_analyzer')
def risk_analyzer():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    # Get user portfolio data
    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()
    cursor.execute('SELECT balance FROM users WHERE user_id = ?', (session['user_id'],))
    balance = cursor.fetchone()[0]
    conn.close()
    
    # Simulate risk analysis
    risk_metrics = {
        'portfolio_value': balance,
        'total_risk': round(random.uniform(10, 25), 2),
        'beta': round(random.uniform(0.8, 1.5), 2),
        'var_95': round(balance * random.uniform(0.05, 0.15), 2),
        'expected_shortfall': round(balance * random.uniform(0.08, 0.20), 2),
        'stress_test_loss': round(balance * random.uniform(0.15, 0.35), 2)
    }
    
    risk_assessment = "MODERATE" if risk_metrics['total_risk'] < 18 else "HIGH"
    
    log_audit(session['user_id'], 'RISK_ANALYZER_ACCESSED', 'User accessed quantum risk analyzer', request.remote_addr)
    
    return render_template('fintech_risk_analyzer.html', 
                         risk_metrics=risk_metrics, risk_assessment=risk_assessment)

@app.route('/logout')
def logout():
    user_id = session.get('user_id')
    if user_id:
        log_audit(user_id, 'LOGOUT', 'User logged out', request.remote_addr)
    
    session.clear()
    flash('You have been logged out successfully', 'info')
    return redirect(url_for('login'))

@app.route('/settings', methods=['GET', 'POST'])
def settings():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    if request.method == 'POST':
        try:
            current_password = request.form.get('current_password', '')
            new_password = request.form.get('new_password', '')
            confirm_new_password = request.form.get('confirm_new_password', '')
            
            conn = sqlite3.connect(DATABASE)
            cursor = conn.cursor()
            cursor.execute('SELECT password_hash FROM users WHERE user_id = ?', (session['user_id'],))
            stored_hash = cursor.fetchone()[0]
            
            if not check_password_hash(stored_hash, current_password):
                flash('Current password is incorrect', 'error')
                conn.close()
                return redirect(url_for('settings'))
            
            is_valid, message = validate_password_strength(new_password)
            if not is_valid:
                flash(message, 'error')
                conn.close()
                return redirect(url_for('settings'))
            
            if new_password != confirm_new_password:
                flash('New passwords do not match', 'error')
                conn.close()
                return redirect(url_for('settings'))
            
            new_hash = generate_password_hash(new_password)
            cursor.execute('UPDATE users SET password_hash = ? WHERE user_id = ?', (new_hash, session['user_id']))
            conn.commit()
            conn.close()
            
            log_audit(session['user_id'], 'PASSWORD_CHANGED', 'User changed password', request.remote_addr)
            flash('Password changed successfully!', 'success')
            
        except Exception as e:
            logging.error(f"Settings error: {str(e)}")
            flash('Settings update failed. Please try again.', 'error')
    
    return render_template('fintech_settings.html')

@app.route('/notifications')
def notifications():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    # Simulate notifications
    notifications = [
        {'id': 1, 'message': 'Your portfolio has increased by 5% this week.', 'type': 'success', 'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S')},
        {'id': 2, 'message': 'Security alert: New login from unknown device.', 'type': 'warning', 'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S')},
        {'id': 3, 'message': 'Welcome to QuantumTrade! Complete your profile for better security.', 'type': 'info', 'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S')},
    ]
    
    log_audit(session['user_id'], 'NOTIFICATIONS_ACCESSED', 'User viewed notifications', request.remote_addr)
    
    return render_template('fintech_notifications.html', notifications=notifications)

@app.route('/investments', methods=['GET', 'POST'])
def investments():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    if request.method == 'POST':
        try:
            asset = sanitize_input(request.form.get('asset', ''))
            amount_str = request.form.get('amount', '')
            investment_type = sanitize_input(request.form.get('investment_type', ''))
            
            # Validate inputs
            if not asset or not investment_type:
                flash('Asset and investment type are required', 'error')
                return render_template('fintech_investments.html')
            
            is_valid, amount = validate_numeric_input(amount_str, min_val=1, max_val=100000)
            if not is_valid:
                flash(f'Invalid amount: {amount}', 'error')
                return render_template('fintech_investments.html')
            
            conn = sqlite3.connect(DATABASE)
            cursor = conn.cursor()
            
            # Get current balance
            cursor.execute('SELECT balance FROM users WHERE user_id = ?', (session['user_id'],))
            current_balance = cursor.fetchone()[0]
            
            if investment_type == 'buy' and current_balance < amount:
                flash('Insufficient funds for investment', 'error')
                conn.close()
                return render_template('fintech_investments.html')
            
            # Update balance
            new_balance = current_balance - amount if investment_type == 'buy' else current_balance + amount
            cursor.execute('UPDATE users SET balance = ? WHERE user_id = ?', (new_balance, session['user_id']))
            
            # Record investment transaction
            cursor.execute('''
                INSERT INTO transactions 
                (user_id, transaction_type, amount, description, balance_after, ip_address)
                VALUES (?, ?, ?, ?, ?, ?)
            ''', (session['user_id'], f'investment_{investment_type}', amount, 
                  f'{investment_type.title()} {asset}', new_balance, request.remote_addr))
            
            conn.commit()
            conn.close()
            
            log_audit(session['user_id'], 'INVESTMENT_TRANSACTION', 
                     f'{investment_type.title()} {asset}: ${amount:.2f}', request.remote_addr)
            
            flash(f'Investment {investment_type} completed successfully!', 'success')
            return redirect(url_for('investments'))
            
        except Exception as e:
            logging.error(f"Investment error: {str(e)}")
            flash('Investment failed. Please try again.', 'error')
    
    return render_template('fintech_investments.html')

@app.route('/analytics')
def analytics():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    try:
        conn = sqlite3.connect(DATABASE)
        cursor = conn.cursor()
        
        # Get user balance and transaction data
        cursor.execute('SELECT balance FROM users WHERE user_id = ?', (session['user_id'],))
        balance = cursor.fetchone()[0]
        
        # Get transaction statistics
        cursor.execute('''
            SELECT transaction_type, COUNT(*), SUM(amount), AVG(amount)
            FROM transactions
            WHERE user_id = ?
            GROUP BY transaction_type
        ''', (session['user_id'],))
        transaction_stats = cursor.fetchall()
        
        # Get monthly spending
        cursor.execute('''
            SELECT strftime('%Y-%m', transaction_date) as month, 
                   transaction_type, SUM(amount)
            FROM transactions
            WHERE user_id = ? AND transaction_date >= date('now', '-6 months')
            GROUP BY month, transaction_type
            ORDER BY month DESC
        ''', (session['user_id'],))
        monthly_data = cursor.fetchall()
        
        conn.close()
        
        # Generate analytics data
        analytics_data = {
            'current_balance': balance,
            'transaction_stats': transaction_stats,
            'monthly_data': monthly_data,
            'portfolio_growth': round(random.uniform(5, 25), 2),
            'risk_score': round(random.uniform(1, 10), 1),
            'diversification': round(random.uniform(60, 95), 1)
        }
        
        log_audit(session['user_id'], 'ANALYTICS_ACCESSED', 'User viewed analytics', request.remote_addr)
        
        return render_template('fintech_analytics.html', analytics=analytics_data)
        
    except Exception as e:
        logging.error(f"Analytics error: {str(e)}")
        flash('Error loading analytics', 'error')
        return redirect(url_for('dashboard'))

@app.route('/budget', methods=['GET', 'POST'])
def budget():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    if request.method == 'POST':
        try:
            category = sanitize_input(request.form.get('category', ''))
            limit_str = request.form.get('limit', '')
            
            if not category:
                flash('Category is required', 'error')
                return render_template('fintech_budget.html')
            
            is_valid, limit_amount = validate_numeric_input(limit_str, min_val=1, max_val=50000)
            if not is_valid:
                flash(f'Invalid limit: {limit_amount}', 'error')
                return render_template('fintech_budget.html')
            
            # Store budget in a simple way (you could create a budget table)
            flash(f'Budget set for {category}: ${limit_amount:.2f}', 'success')
            log_audit(session['user_id'], 'BUDGET_SET', f'Budget set for {category}: ${limit_amount:.2f}', request.remote_addr)
            
        except Exception as e:
            logging.error(f"Budget error: {str(e)}")
            flash('Budget setting failed. Please try again.', 'error')
    
    # Mock budget data
    budget_data = {
        'Food': {'limit': 800, 'spent': 450, 'remaining': 350},
        'Transportation': {'limit': 300, 'spent': 180, 'remaining': 120},
        'Entertainment': {'limit': 200, 'spent': 90, 'remaining': 110},
        'Shopping': {'limit': 500, 'spent': 320, 'remaining': 180}
    }
    
    return render_template('fintech_budget.html', budget_data=budget_data)

@app.route('/cards')
def cards():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    # Mock card data
    cards_data = [
        {
            'id': 1,
            'name': 'FinPulse Platinum',
            'number': '**** **** **** 1234',
            'type': 'Credit',
            'balance': 2500.00,
            'limit': 5000.00,
            'status': 'Active'
        },
        {
            'id': 2,
            'name': 'FinPulse Debit',
            'number': '**** **** **** 5678',
            'type': 'Debit',
            'balance': 0.00,
            'limit': 0.00,
            'status': 'Active'
        }
    ]
    
    log_audit(session['user_id'], 'CARDS_ACCESSED', 'User viewed cards', request.remote_addr)
    
    return render_template('fintech_cards.html', cards=cards_data)

@app.route('/rewards')
def rewards():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    # Mock rewards data
    rewards_data = {
        'total_points': 2450,
        'points_this_month': 150,
        'cashback_earned': 48.50,
        'tier': 'Gold',
        'next_tier_points': 550,
        'recent_rewards': [
            {'date': '2024-01-15', 'description': 'Transaction Bonus', 'points': 50},
            {'date': '2024-01-10', 'description': 'Monthly Spending', 'points': 100},
            {'date': '2024-01-05', 'description': 'Referral Bonus', 'points': 250}
        ]
    }
    
    log_audit(session['user_id'], 'REWARDS_ACCESSED', 'User viewed rewards', request.remote_addr)
    
    return render_template('fintech_rewards.html', rewards=rewards_data)

# Error handlers
@app.errorhandler(404)
def not_found_error(error):
    return render_template('fintech_error.html', 
                         error_code=404, 
                         error_message="Page not found"), 404

@app.errorhandler(500)
def internal_error(error):
    logging.error(f"Internal server error: {str(error)}")
    return render_template('fintech_error.html', 
                         error_code=500, 
                         error_message="Internal server error"), 500

@app.errorhandler(413)
def file_too_large(error):
    flash('File too large. Maximum size is 16MB.', 'error')
    return redirect(url_for('upload_file'))

# Create templates with modern fintech theme
def create_templates():
    os.makedirs('templates', exist_ok=True)
    
    templates = {
        # New purple/teal color theme base template
        'fintech_base.html': r'''<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{% block title %}FinPulse{% endblock %}</title>
    <link href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.0.0/css/all.min.css" rel="stylesheet">
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&display=swap" rel="stylesheet">
    <style>
        * { 
            margin: 0; 
            padding: 0; 
            box-sizing: border-box; 
        }
        
        :root {
            /* New purple/teal theme */
            --bg-primary: #f8fafc;
            --bg-secondary: #ffffff;
            --bg-gradient: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            --border-color: #e2e8f0;
            --text-primary: #1a202c;
            --text-secondary: #4a5568;
            --text-muted: #718096;
            --accent-primary: #667eea;
            --accent-secondary: #764ba2;
            --accent-tertiary: #f093fb;
            --accent-danger: #f56565;
            --accent-warning: #ed8936;
            --accent-success: #48bb78;
            --accent-teal: #38b2ac;
            --shadow: 0 1px 3px rgba(0,0,0,0.1);
            --shadow-lg: 0 4px 16px rgba(102, 126, 234, 0.15);
            --radius: 12px;
        }
        
        body {
            font-family: 'Inter', sans-serif;
            background: var(--bg-primary);
            color: var(--text-primary);
            line-height: 1.6;
            min-height: 100vh;
            padding-bottom: 90px; /* Space for bottom taskbar */
        }
        
        /* Main Content */
        .main-content {
            max-width: 1200px;
            margin: 0 auto;
            padding: 2rem 1rem;
        }
        
        /* Top Bar with gradient */
        .top-bar {
            background: var(--bg-gradient);
            color: white;
            padding: 1.5rem 0;
            margin-bottom: 2rem;
            position: sticky;
            top: 0;
            z-index: 100;
            box-shadow: var(--shadow-lg);
        }
        
        .top-bar-content {
            max-width: 1200px;
            margin: 0 auto;
            padding: 0 1rem;
            display: flex;
            justify-content: space-between;
            align-items: center;
        }
        
        .logo {
            font-size: 1.8rem;
            font-weight: 700;
            color: white;
            text-decoration: none;
            display: flex;
            align-items: center;
            gap: 0.5rem;
        }
        
        .logo i {
            background: rgba(255,255,255,0.2);
            padding: 0.5rem;
            border-radius: 50%;
        }
        
        .user-info {
            display: flex;
            align-items: center;
            gap: 1rem;
            color: rgba(255,255,255,0.9);
            font-size: 0.9rem;
        }
        
        /* Enhanced Bottom Taskbar */
        .bottom-taskbar {
            position: fixed;
            bottom: 0;
            left: 0;
            right: 0;
            background: var(--bg-secondary);
            border-top: 1px solid var(--border-color);
            padding: 1rem;
            z-index: 1000;
            box-shadow: 0 -4px 20px rgba(102, 126, 234, 0.1);
            backdrop-filter: blur(10px);
        }
        
        .taskbar-content {
            max-width: 900px;
            margin: 0 auto;
            display: grid;
            grid-template-columns: repeat(7, 1fr);
            gap: 0.5rem;
            align-items: center;
        }
        
        .taskbar-item {
            display: flex;
            flex-direction: column;
            align-items: center;
            gap: 0.25rem;
            text-decoration: none;
            color: var(--text-muted);
            transition: all 0.3s ease;
            padding: 0.75rem 0.5rem;
            border-radius: var(--radius);
            position: relative;
            overflow: hidden;
        }
        
        .taskbar-item::before {
            content: '';
            position: absolute;
            top: 0;
            left: 0;
            right: 0;
            bottom: 0;
            background: var(--bg-gradient);
            opacity: 0;
            transition: opacity 0.3s ease;
            border-radius: var(--radius);
        }
        
        .taskbar-item:hover,
        .taskbar-item.active {
            color: white;
            transform: translateY(-2px);
        }
        
        .taskbar-item:hover::before,
        .taskbar-item.active::before {
            opacity: 1;
        }
        
        .taskbar-item i,
        .taskbar-item span {
            position: relative;
            z-index: 1;
        }
        
        .taskbar-item i {
            font-size: 1.3rem;
        }
        
        .taskbar-item span {
            font-size: 0.7rem;
            font-weight: 500;
        }
        
        /* Enhanced Cards */
        .card {
            background: var(--bg-secondary);
            border: 1px solid var(--border-color);
            border-radius: var(--radius);
            padding: 2rem;
            margin-bottom: 2rem;
            box-shadow: var(--shadow);
            transition: all 0.3s ease;
        }
        
        .card:hover {
            box-shadow: var(--shadow-lg);
            transform: translateY(-2px);
        }
        
        .card-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 1.5rem;
            padding-bottom: 1rem;
            border-bottom: 2px solid var(--border-color);
        }
        
        .card-title {
            font-size: 1.2rem;
            font-weight: 600;
            color: var(--text-primary);
            display: flex;
            align-items: center;
            gap: 0.75rem;
        }
        
        .card-title i {
            color: var(--accent-primary);
            font-size: 1.3rem;
        }
        
        /* Enhanced Stats Grid */
        .stats-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
            gap: 1.5rem;
            margin-bottom: 2rem;
        }
        
        .stat-card {
            background: var(--bg-secondary);
            border: 1px solid var(--border-color);
            border-radius: var(--radius);
            padding: 2rem;
            text-align: center;
            box-shadow: var(--shadow);
            transition: all 0.3s ease;
            position: relative;
            overflow: hidden;
        }
        
        .stat-card::before {
            content: '';
            position: absolute;
            top: 0;
            left: 0;
            right: 0;
            height: 4px;
            background: var(--bg-gradient);
        }
        
        .stat-card:hover {
            box-shadow: var(--shadow-lg);
            transform: translateY(-5px);
        }
        
        .stat-value {
            font-size: 2.5rem;
            font-weight: 800;
            color: var(--text-primary);
            margin-bottom: 0.5rem;
            background: var(--bg-gradient);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            background-clip: text;
        }
        
        .stat-label {
            color: var(--text-secondary);
            font-size: 1rem;
            font-weight: 500;
        }
        
        .stat-change {
            margin-top: 0.75rem;
            font-size: 0.9rem;
            font-weight: 600;
            padding: 0.25rem 0.75rem;
            border-radius: 20px;
            display: inline-flex;
            align-items: center;
            gap: 0.25rem;
        }
        
        .stat-change.up {
            background: rgba(72, 187, 120, 0.1);
            color: var(--accent-success);
        }
        
        .stat-change.down {
            background: rgba(245, 101, 101, 0.1);
            color: var(--accent-danger);
        }
        
        /* Enhanced Forms */
        .form-group {
            margin-bottom: 1.5rem;
        }
        
        .form-label {
            display: block;
            margin-bottom: 0.5rem;
            font-weight: 600;
            color: var(--text-primary);
        }
        
        .form-input, .form-select, .form-textarea {
            width: 100%;
            padding: 1rem;
            border: 2px solid var(--border-color);
            border-radius: var(--radius);
            font-size: 0.95rem;
            background: var(--bg-secondary);
            color: var(--text-primary);
            transition: all 0.3s ease;
        }
        
        .form-input:focus, .form-select:focus, .form-textarea:focus {
            outline: none;
            border-color: var(--accent-primary);
            box-shadow: 0 0 0 3px rgba(102, 126, 234, 0.1);
            transform: translateY(-1px);
        }
        
        /* Enhanced Buttons */
        .btn {
            padding: 1rem 2rem;
            border: none;
            border-radius: var(--radius);
            font-weight: 600;
            cursor: pointer;
            text-decoration: none;
            display: inline-flex;
            align-items: center;
            gap: 0.75rem;
            transition: all 0.3s ease;
            font-size: 0.95rem;
            position: relative;
            overflow: hidden;
        }
        
        .btn::before {
            content: '';
            position: absolute;
            top: 0;
            left: -100%;
            width: 100%;
            height: 100%;
            background: linear-gradient(90deg, transparent, rgba(255,255,255,0.2), transparent);
            transition: left 0.5s ease;
        }
        
        .btn:hover::before {
            left: 100%;
        }
        
        .btn-primary {
            background: var(--bg-gradient);
            color: white;
            box-shadow: var(--shadow-lg);
        }
        
        .btn-primary:hover {
            transform: translateY(-2px);
            box-shadow: 0 8px 25px rgba(102, 126, 234, 0.3);
        }
        
        .btn-secondary {
            background: var(--bg-primary);
            color: var(--text-primary);
            border: 2px solid var(--border-color);
        }
        
        .btn-secondary:hover {
            background: var(--bg-secondary);
            border-color: var(--accent-primary);
        }
        
        .btn-danger {
            background: linear-gradient(135deg, var(--accent-danger) 0%, #fc8181 100%);
            color: white;
        }
        
        .btn-success {
            background: linear-gradient(135deg, var(--accent-success) 0%, #68d391 100%);
            color: white;
        }
        
        /* Enhanced Alerts */
        .alert {
            padding: 1.25rem;
            border-radius: var(--radius);
            margin-bottom: 1.5rem;
            display: flex;
            align-items: center;
            gap: 0.75rem;
            font-weight: 500;
            border-left: 4px solid;
        }
        
        .alert-success {
            background: rgba(72, 187, 120, 0.1);
            color: var(--accent-success);
            border-left-color: var(--accent-success);
        }
        
        .alert-error {
            background: rgba(245, 101, 101, 0.1);
            color: var(--accent-danger);
            border-left-color: var(--accent-danger);
        }
        
        .alert-warning {
            background: rgba(237, 137, 54, 0.1);
            color: var(--accent-warning);
            border-left-color: var(--accent-warning);
        }
        
        .alert-info {
            background: rgba(102, 126, 234, 0.1);
            color: var(--accent-primary);
            border-left-color: var(--accent-primary);
        }
        
        /* Enhanced Tables */
        table {
            width: 100%;
            border-collapse: collapse;
            margin-top: 1rem;
            border-radius: var(--radius);
            overflow: hidden;
            box-shadow: var(--shadow);
        }
        
        table th, table td {
            padding: 1rem;
            text-align: left;
            border-bottom: 1px solid var(--border-color);
        }
        
        table th {
            background: var(--bg-gradient);
            color: white;
            font-weight: 600;
            font-size: 0.85rem;
            text-transform: uppercase;
            letter-spacing: 0.05em;
        }
        
        table tbody tr {
            transition: all 0.2s ease;
        }
        
        table tbody tr:hover {
            background: rgba(102, 126, 234, 0.05);
        }
        
        /* Auth Pages */
        .auth-container {
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
            padding: 2rem 1rem;
            background: var(--bg-gradient);
        }
        
        .auth-card {
            background: var(--bg-secondary);
            border: 1px solid var(--border-color);
            border-radius: var(--radius);
            padding: 3rem;
            width: 100%;
            max-width: 450px;
            box-shadow: 0 20px 40px rgba(102, 126, 234, 0.2);
        }
        
        .auth-header {
            text-align: center;
            margin-bottom: 2rem;
        }
        
        .auth-logo {
            font-size: 3rem;
            background: var(--bg-gradient);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            background-clip: text;
            margin-bottom: 1rem;
        }
        
        .auth-title {
            font-size: 1.8rem;
            font-weight: 700;
            margin-bottom: 0.5rem;
            color: var(--text-primary);
        }
        
        .auth-subtitle {
            color: var(--text-secondary);
            font-size: 1rem;
        }
        
        /* Enhanced Badge */
        .badge {
            display: inline-flex;
            align-items: center;
            gap: 0.5rem;
            padding: 0.5rem 1rem;
            border-radius: 20px;
            font-size: 0.8rem;
            font-weight: 600;
        }
        
        .badge-success {
            background: rgba(72, 187, 120, 0.15);
            color: var(--accent-success);
        }
        
        .badge-danger {
            background: rgba(245, 101, 101, 0.15);
            color: var(--accent-danger);
        }
        
        .badge-warning {
            background: rgba(237, 137, 54, 0.15);
            color: var(--accent-warning);
        }
        
        .badge-info {
            background: rgba(102, 126, 234, 0.15);
            color: var(--accent-primary);
        }
        
        /* Password wrapper */
        .password-wrapper {
            position: relative;
        }
        
        .password-wrapper input {
            padding-right: 3rem;
        }
        
        .password-toggle-btn {
            position: absolute;
            right: 1rem;
            top: 50%;
            transform: translateY(-50%);
            background: none;
            border: none;
            color: var(--text-muted);
            cursor: pointer;
            padding: 0.5rem;
            border-radius: 50%;
            transition: all 0.2s ease;
        }
        
        .password-toggle-btn:hover {
            color: var(--accent-primary);
            background: rgba(102, 126, 234, 0.1);
        }
        
        /* Enhanced Quick Actions */
        .quick-actions {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
            gap: 1.5rem;
            margin-bottom: 2rem;
        }
        
        .quick-action {
            background: var(--bg-secondary);
            border: 2px solid var(--border-color);
            border-radius: var(--radius);
            padding: 2rem;
            text-align: center;
            text-decoration: none;
            color: var(--text-primary);
            transition: all 0.3s ease;
            box-shadow: var(--shadow);
            position: relative;
            overflow: hidden;
        }
        
        .quick-action::before {
            content: '';
            position: absolute;
            top: 0;
            left: 0;
            right: 0;
            bottom: 0;
            background: var(--bg-gradient);
            opacity: 0;
            transition: opacity 0.3s ease;
        }
        
        .quick-action:hover {
            color: white;
            transform: translateY(-5px);
            box-shadow: 0 15px 35px rgba(102, 126, 234, 0.3);
        }
        
        .quick-action:hover::before {
            opacity: 1;
        }
        
        .quick-action i,
        .quick-action-label {
            position: relative;
            z-index: 1;
        }
        
        .quick-action i {
            font-size: 2.5rem;
            margin-bottom: 1rem;
            display: block;
            color: var(--accent-primary);
        }
        
        .quick-action:hover i {
            color: white;
        }
        
        .quick-action-label {
            font-weight: 600;
            font-size: 1.1rem;
        }
        
        /* Responsive */
        @media (max-width: 768px) {
            .main-content {
                padding: 1rem 0.5rem;
            }
            
            .stats-grid {
                grid-template-columns: 1fr;
            }
            
            .taskbar-content {
                grid-template-columns: repeat(7, 1fr);
                gap: 0.25rem;
            }
            
            .taskbar-item span {
                font-size: 0.6rem;
            }
            
            .quick-actions {
                grid-template-columns: repeat(2, 1fr);
                gap: 1rem;
            }
        }
        
        .divider {
            height: 2px;
            background: var(--bg-gradient);
            margin: 2rem 0;
            border-radius: 1px;
        }
        
        small {
            display: block;
            color: var(--text-secondary);
            font-size: 0.85rem;
            margin-top: 0.5rem;
        }
        
        /* Custom scrollbar */
        ::-webkit-scrollbar {
            width: 8px;
        }
        
        ::-webkit-scrollbar-track {
            background: var(--bg-primary);
        }
        
        ::-webkit-scrollbar-thumb {
            background: var(--accent-primary);
            border-radius: 4px;
        }
        
        ::-webkit-scrollbar-thumb:hover {
            background: var(--accent-secondary);
        }
    </style>
</head>
<body>
    {% if session.user_id %}
    <!-- Top Bar -->
    <div class="top-bar">
        <div class="top-bar-content">
            <a href="{{ url_for('dashboard') }}" class="logo">
                <i class="fas fa-heartbeat"></i>
                FinPulse
            </a>
            <div class="user-info">
                <i class="fas fa-user-circle"></i>
                {{ session.username }}
            </div>
        </div>
    </div>
    
    <!-- Enhanced Bottom Taskbar -->
    <div class="bottom-taskbar">
        <div class="taskbar-content">
            <a href="{{ url_for('dashboard') }}" class="taskbar-item {% if request.endpoint == 'dashboard' %}active{% endif %}">
                <i class="fas fa-home"></i>
                <span>Home</span>
            </a>
            <a href="{{ url_for('transaction') }}" class="taskbar-item {% if request.endpoint == 'transaction' %}active{% endif %}">
                <i class="fas fa-exchange-alt"></i>
                <span>Transfer</span>
            </a>
            <a href="{{ url_for('investments') }}" class="taskbar-item {% if request.endpoint == 'investments' %}active{% endif %}">
                <i class="fas fa-chart-line"></i>
                <span>Invest</span>
            </a>
            <a href="{{ url_for('upload_file') }}" class="taskbar-item {% if request.endpoint == 'upload_file' %}active{% endif %}">
                <i class="fas fa-upload"></i>
                <span>Upload</span>
            </a>
            <a href="{{ url_for('audit_logs') }}" class="taskbar-item {% if request.endpoint == 'audit_logs' %}active{% endif %}">
                <i class="fas fa-shield-alt"></i>
                <span>Logs</span>
            </a>
            <a href="{{ url_for('profile') }}" class="taskbar-item {% if request.endpoint == 'profile' %}active{% endif %}">
                <i class="fas fa-user"></i>
                <span>Profile</span>
            </a>
            <a href="{{ url_for('logout') }}" class="taskbar-item">
                <i class="fas fa-sign-out-alt"></i>
                <span>Logout</span>
            </a>
        </div>
    </div>
    {% endif %}
    
    <!-- Main Content -->
    <div class="main-content">
        {% with messages = get_flashed_messages(with_categories=true) %}
            {% if messages %}
                {% for category, message in messages %}
                    <div class="alert alert-{{ category }}">
                        <i class="fas fa-{{ 'check-circle' if category == 'success' else 'exclamation-triangle' if category == 'warning' else 'times-circle' if category == 'error' else 'info-circle' }}"></i>
                        {{ message }}
                    </div>
                {% endfor %}
            {% endif %}
        {% endwith %}
        
        {% block content %}{% endblock %}
    </div>
    
    <script>
        function togglePasswordVisibility(inputId, buttonElement) {
            const input = document.getElementById(inputId);
            const icon = buttonElement.querySelector('i');
            
            if (input.type === 'password') {
                input.type = 'text';
                icon.className = 'fas fa-eye-slash';
            } else {
                input.type = 'password';
                icon.className = 'fas fa-eye';
            }
        }
        
        // Auto-hide alerts with animation
        setTimeout(() => {
            document.querySelectorAll('.alert').forEach(alert => {
                alert.style.opacity = '0';
                alert.style.transform = 'translateX(100%)';
                setTimeout(() => alert.remove(), 300);
            });
        }, 4000);
        
        // Add some interactive animations
        document.addEventListener('DOMContentLoaded', function() {
            // Animate stat cards on scroll
            const observerOptions = {
                threshold: 0.1,
                rootMargin: '0px 0px -50px 0px'
            };
            
            const observer = new IntersectionObserver(function(entries) {
                entries.forEach(entry => {
                    if (entry.isIntersecting) {
                        entry.target.style.opacity = '1';
                        entry.target.style.transform = 'translateY(0)';
                    }
                });
            }, observerOptions);
            
            document.querySelectorAll('.stat-card, .quick-action').forEach(card => {
                card.style.opacity = '0';
                card.style.transform = 'translateY(20px)';
                card.style.transition = 'opacity 0.6s ease, transform 0.6s ease';
                observer.observe(card);
            });
        });
    </script>
</body>
</html>''',

        'fintech_register.html': '''{% extends "fintech_base.html" %}
{% block title %}Register - FinPulse{% endblock %}
{% block content %}
<div class="auth-container">
    <div class="auth-card">
        <div class="auth-header">
            <div class="auth-logo">
                <i class="fas fa-heartbeat"></i>
            </div>
            <h1 class="auth-title">Join FinPulse</h1>
            <p class="auth-subtitle">Your financial pulse, simplified</p>
        </div>
        
        <form method="POST">
            <div class="form-group">
                <label class="form-label">Email Address</label>
                <input type="email" name="email" class="form-input" required placeholder="Enter your email">
            </div>
            
            <div class="form-group">
                <label class="form-label">Password</label>
                <div class="password-wrapper">
                    <input type="password" id="register-password" name="password" class="form-input" required placeholder="Create a strong password">
                    <button type="button" class="password-toggle-btn" onclick="togglePasswordVisibility('register-password', this)">
                        <i class="fas fa-eye"></i>
                    </button>
                </div>
                <small>Min 8 chars with uppercase, lowercase, digit & special character</small>
            </div>
            
            <div class="form-group">
                <label class="form-label">Confirm Password</label>
                <div class="password-wrapper">
                    <input type="password" id="confirm-password" name="confirm_password" class="form-input" required placeholder="Confirm your password">
                    <button type="button" class="password-toggle-btn" onclick="togglePasswordVisibility('confirm-password', this)">
                        <i class="fas fa-eye"></i>
                    </button>
                </div>
            </div>
            
            <button type="submit" class="btn btn-primary" style="width: 100%;">
                <i class="fas fa-rocket"></i>
                Start Your Journey
            </button>
        </form>
        
        <div class="divider"></div>
        
        <p style="text-align: center; color: var(--text-secondary);">
            Already have an account? 
            <a href="{{ url_for('login') }}" style="color: var(--accent-primary); font-weight: 600; text-decoration: none;">
                Sign In
            </a>
        </p>
    </div>
</div>
{% endblock %}''',

        'fintech_login.html': '''{% extends "fintech_base.html" %}
{% block title %}Login - FinPulse{% endblock %}
{% block content %}
<div class="auth-container">
    <div class="auth-card">
        <div class="auth-header">
            <div class="auth-logo">
                <i class="fas fa-heartbeat"></i>
           
            </div>
            <h1 class="auth-title">Welcome Back</h1>
            <p class="auth-subtitle">Continue your financial journey</p>
        </div>
        
        <form method="POST">
            <div class="form-group">
                <label class="form-label">Email</label>
                <input type="email" name="email" class="form-input" required placeholder="Enter your email">
            </div>
            
            <div class="form-group">
                <label class="form-label">Password</label>
                <div class="password-wrapper">
                    <input type="password" id="login-password" name="password" class="form-input" required placeholder="Enter your password">
                    <button type="button" class="password-toggle-btn" onclick="togglePasswordVisibility('login-password', this)">
                        <i class="fas fa-eye"></i>
                    </button>
                </div>
            </div>
            
            <button type="submit" class="btn btn-primary" style="width: 100%;">
                <i class="fas fa-sign-in-alt"></i>
                Sign In
            </button>
        </form>
        
        <div class="divider"></div>
        
        <p style="text-align: center; color: var(--text-secondary);">
            New to FinPulse? 
            <a href="{{ url_for('register') }}" style="color: var(--accent-primary); font-weight: 600; text-decoration: none;">
                Create Account
            </a>
        </p>
    </div>
</div>
{% endblock %}''',

        'fintech_dashboard.html': '''{% extends "fintech_base.html" %}
{% block title %}Dashboard - FinPulse{% endblock %}
{% block content %}
<div style="margin-bottom: 2rem;">
    <h1 style="font-size: 2rem; font-weight: 800; background: var(--bg-gradient); -webkit-background-clip: text; -webkit-text-fill-color: transparent; background-clip: text; margin-bottom: 0.5rem;">
        Financial Pulse Check
    </h1>
    <p style="color: var(--text-secondary); font-size: 1.1rem;">Your wealth is growing stronger 💪</p>
</div>

<!-- Enhanced Portfolio Stats -->
<div class="stats-grid">
    <div class="stat-card">
        <div class="stat-value">${{ "%.2f"|format(user[4]) }}</div>
        <div class="stat-label">Portfolio Value</div>
        <div class="stat-change up">
            <i class="fas fa-trending-up"></i> +12.5% this month
        </div>
    </div>
    
    <div class="stat-card">
        <div class="stat-value">{{ transactions|length }}</div>
        <div class="stat-label">Total Transactions</div>
        <div class="stat-change up">
            <i class="fas fa-arrow-up"></i> +3 this week
        </div>
    </div>
    
    <div class="stat-card">
        <div class="stat-value">85%</div>
        <div class="stat-label">Financial Health Score</div>
        <div class="stat-change up">
            <i class="fas fa-heart"></i> Excellent
        </div>
    </div>
    
    <div class="stat-card">
        <div class="stat-value">2,450</div>
        <div class="stat-label">Reward Points</div>
        <div class="stat-change up">
            <i class="fas fa-gift"></i> +150 earned
        </div>
    </div>
</div>

<!-- Enhanced Quick Actions -->
<div class="quick-actions">
    <a href="{{ url_for('transaction') }}" class="quick-action">
        <i class="fas fa-paper-plane"></i>
        <div class="quick-action-label">Send Money</div>
    </a>
    <a href="{{ url_for('investments') }}" class="quick-action">
        <i class="fas fa-chart-line"></i>
        <div class="quick-action-label">Invest Now</div>
    </a>
    <a href="{{ url_for('analytics') }}" class="quick-action">
        <i class="fas fa-analytics"></i>
        <div class="quick-action-label">View Analytics</div>
    </a>
    <a href="{{ url_for('cards') }}" class="quick-action">
        <i class="fas fa-credit-card"></i>
        <div class="quick-action-label">My Cards</div>
    </a>
</div>

<!-- Recent Activity -->
<div class="card">
    <div class="card-header">
        <h2 class="card-title">
    <form method="POST">
        <div style="display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 1rem; margin-bottom: 1.5rem;">
            <div class="form-group">
                <label class="form-label">Asset</label>
                <select name="asset" class="form-select" required>
                    <option value="">Select Asset</option>
                    <option value="BTC">Bitcoin (BTC)</option>
                    <option value="ETH">Ethereum (ETH)</option>
                    <option value="AAPL">Apple Inc. (AAPL)</option>
                    <option value="TSLA">Tesla Inc. (TSLA)</option>
                    <option value="SPY">S&P 500 ETF (SPY)</option>
                </select>
            </div>
            
            <div class="form-group">
                <label class="form-label">Investment Type</label>
                <select name="investment_type" class="form-select" required>
                    <option value="">Select Type</option>
                    <option value="buy">Buy</option>
                    <option value="sell">Sell</option>
                </select>
            </div>
            
            <div class="form-group">
                <label class="form-label">Amount ($)</label>
                <input type="number" name="amount" class="form-input" step="0.01" min="1" required placeholder="0.00">
            </div>
        </div>
        
        <button type="submit" class="btn btn-primary">
            <i class="fas fa-chart-line"></i>
            Execute Investment
        </button>
    </form>
</div>

<div class="stats-grid">
    <div class="stat-card">
        <div class="stat-value">$8,450</div>
        <div class="stat-label">Investment Portfolio</div>
        <div class="stat-change up">
            <i class="fas fa-trending-up"></i> +15.2%
        </div>
    </div>
    
    <div class="stat-card">
        <div class="stat-value">12</div>
        <div class="stat-label">Active Positions</div>
        <div class="stat-change up">
            <i class="fas fa-plus"></i> +2 this month
        </div>
    </div>
    
    <div class="stat-card">
        <div class="stat-value">$1,240</div>
        <div class="stat-label">Total Gains</div>
        <div class="stat-change up">
            <i class="fas fa-dollar-sign"></i> +$340 this week
        </div>
    </div>
</div>
{% endblock %}''',

        'fintech_analytics.html': '''{% extends "fintech_base.html" %}
{% block title %}Analytics - FinPulse{% endblock %}
{% block content %}
<div style="margin-bottom: 2rem;">
    <h1 style="font-size: 2rem; font-weight: 800; background: var(--bg-gradient); -webkit-background-clip: text; -webkit-text-fill-color: transparent; background-clip: text; margin-bottom: 0.5rem;">
        Financial Analytics
    </h1>
    <p style="color: var(--text-secondary); font-size: 1.1rem;">Deep insights into your financial health</p>
</div>

<div class="stats-grid">
    <div class="stat-card">
        <div class="stat-value">${{ "%.2f"|format(analytics.current_balance) }}</div>
        <div class="stat-label">Current Balance</div>
    </div>
    
    <div class="stat-card">
        <div class="stat-value">{{ analytics.portfolio_growth }}%</div>
        <div class="stat-label">Portfolio Growth</div>
        <div class="stat-change up">
            <i class="fas fa-arrow-up"></i> YTD
        </div>
    </div>
    
    <div class="stat-card">
        <div class="stat-value">{{ analytics.risk_score }}/10</div>
        <div class="stat-label">Risk Score</div>
        <div class="stat-change {{ 'up' if analytics.risk_score < 5 else 'down' }}">
            <i class="fas fa-shield-alt"></i> {{ 'Low Risk' if analytics.risk_score < 5 else 'Moderate Risk' }}
        </div>
    </div>
    
    <div class="stat-card">
        <div class="stat-value">{{ analytics.diversification }}%</div>
        <div class="stat-label">Diversification</div>
        <div class="stat-change up">
            <i class="fas fa-chart-pie"></i> Well Balanced
        </div>
    </div>
</div>

<div class="card">
    <div class="card-header">
        <h2 class="card-title">
            <i class="fas fa-chart-bar"></i>
            Transaction Analytics
        </h2>
    </div>
    
    {% if analytics.transaction_stats %}
    <table>
        <thead>
            <tr>
                <th>Transaction Type</th>
                <th>Count</th>
                <th>Total Amount</th>
                <th>Average Amount</th>
            </tr>
        </thead>
        <tbody>
            {% for stat in analytics.transaction_stats %}
            <tr>
                <td>
                    <span class="badge badge-info">{{ stat[0].title() }}</span>
                </td>
                <td>{{ stat[1] }}</td>
                <td>${{ "%.2f"|format(stat[2]) }}</td>
                <td>${{ "%.2f"|format(stat[3]) }}</td>
            </tr>
            {% endfor %}
        </tbody>
    </table>
    {% else %}
    <p style="text-align: center; padding: 2rem; color: var(--text-muted);">No transaction data available for analysis.</p>
    {% endif %}
</div>
{% endblock %}''',

        'fintech_cards.html': '''{% extends "fintech_base.html" %}
{% block title %}Cards - FinPulse{% endblock %}
{% block content %}
<div style="margin-bottom: 2rem;">
    <h1 style="font-size: 2rem; font-weight: 800; background: var(--bg-gradient); -webkit-background-clip: text; -webkit-text-fill-color: transparent; background-clip: text; margin-bottom: 0.5rem;">
        My Cards
    </h1>
    <p style="color: var(--text-secondary);">Manage your FinPulse cards</p>
</div>

<div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(350px, 1fr)); gap: 2rem; margin-bottom: 2rem;">
    {% for card in cards %}
    <div class="card" style="background: var(--bg-gradient); color: white; position: relative; overflow: hidden;">
        <div style="position: absolute; top: -50px; right: -50px; width: 100px; height: 100px; background: rgba(255,255,255,0.1); border-radius: 50%;"></div>
        <div style="position: absolute; bottom: -30px; left: -30px; width: 80px; height: 80px; background: rgba(255,255,255,0.1); border-radius: 50%;"></div>
        
        <div style="position: relative, z-index: 1;">
            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 2rem;">
                <h3 style="font-size: 1.2rem; font-weight: 600;">{{ card.name }}</h3>
                <i class="fas fa-{{ 'credit-card' if card.type == 'Credit' else 'university' }}" style="font-size: 2rem; opacity: 0.7;"></i>
            </div>
            
            <div style="font-family: monospace; font-size: 1.3rem; font-weight: 600; margin-bottom: 1.5rem; letter-spacing: 2px;">
                {{ card.number }}
            </div>
            
            <div style="display: flex; justify-content: space-between; align-items: center;">
                <div>
                    <div style="font-size: 0.8rem; opacity: 0.8; margin-bottom: 0.25rem;">{{ card.type }} Card</div>
                    <div style="font-size: 1.1rem; font-weight: 600;">
                        {% if card.type == 'Credit' %}
                            ${{ "%.2f"|format(card.balance) }} / ${{ "%.2f"|format(card.limit) }}
                        {% else %}
                            Available Balance
                        {% endif %}
                    </div>
                </div>
                <div style="text-align: right;">
                    <div style="font-size: 0.8rem; opacity: 0.8; margin-bottom: 0.25rem;">Status</div>
                    <span class="badge badge-success">{{ card.status }}</span>
                </div>
                       </div>
        </div>
    </div>
    {% endfor %}
</div>

<div class="quick-actions">
    <div class="quick-action" style="cursor: default;">
        <i class="fas fa-plus-circle"></i>
        <div class="quick-action-label">Request New Card</div>
    </div>
    <div class="quick-action" style="cursor: default;">
        <i class="fas fa-lock"></i>
        <div class="quick-action-label">Freeze Cards</div>
    </div>
    <div class="quick-action" style="cursor: default;">
        <i class="fas fa-cog"></i>
        <div class="quick-action-label">Card Settings</div>
    </div>
</div>
{% endblock %}''',

        'fintech_error.html': '''{% extends "fintech_base.html" %}
{% block title %}Error - QuantumTrade{% endblock %}
{% block content %}
<div style="text-align: center; padding: 4rem 1rem;">
    <div style="font-size: 4rem; color: var(--accent-danger); margin-bottom: 1rem;">
        <i class="fas fa-exclamation-triangle"></i>
    </div>
    <h1 style="font-size: 2rem; font-weight: 700; margin-bottom: 0.5rem;">Error {{ error_code }}</h1>
    <p style="color: var(--text-secondary); margin-bottom: 2rem;">{{ error_message }}</p>
    
    <div style="display: flex; gap: 1rem; justify-content: center;">
        <a href="{{ url_for('dashboard') }}" class="btn btn-primary">
            <i class="fas fa-home"></i>
            Go Home
        </a>
        <a href="{{ url_for('login') }}" class="btn btn-secondary">
            <i class="fas fa-sign-in-alt"></i>
            Login
        </a>
    </div>
</div>
{% endblock %}''',

        'fintech_transaction.html': '''{% extends "fintech_base.html" %}
{% block title %}Transaction - FinPulse{% endblock %}
{% block content %}
<div style="margin-bottom: 2rem;">
    <h1 style="font-size: 2rem; font-weight: 800; background: var(--bg-gradient); -webkit-background-clip: text; -webkit-text-fill-color: transparent; background-clip: text; margin-bottom: 0.5rem;">
        New Transaction
    </h1>
    <p style="color: var(--text-secondary); font-size: 1.1rem;">Transfer funds securely and instantly</p>
</div>

<div class="card">
    <form method="POST">
        <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 1.5rem; margin-bottom: 1.5rem;">
            <div class="form-group">
                <label class="form-label">Transaction Type</label>
                <select name="transaction_type" class="form-select" required>
                    <option value="">Select Type</option>
                    <option value="deposit">Deposit</option>
                    <option value="withdrawal">Withdrawal</option>
                    <option value="transfer">Transfer</option>
                </select>
            </div>
            
            <div class="form-group">
                <label class="form-label">Amount ($)</label>
                <input type="number" name="amount" class="form-input" step="0.01" min="0.01" required placeholder="0.00">
            </div>
        </div>
        
        <div class="form-group">
            <label class="form-label">Recipient Account (for transfers)</label>
            <input type="text" name="recipient_account" class="form-input" placeholder="Account number or email">
        </div>
        
        <div class="form-group">
            <label class="form-label">Description</label>
            <input type="text" name="description" class="form-input" maxlength="200" placeholder="Transaction description">
        </div>
        
        <div class="form-group">
            <label class="form-label">Notes (Optional, Encrypted)</label>
            <textarea name="notes" class="form-textarea" rows="3" placeholder="Private notes about this transaction"></textarea>
        </div>
        
        <button type="submit" class="btn btn-primary" style="width: 100%;">
            <i class="fas fa-paper-plane"></i>
            Process Transaction
        </button>
    </form>
</div>
{% endblock %}''',

        'fintech_investments.html': '''{% extends "fintech_base.html" %}
{% block title %}Investments - FinPulse{% endblock %}
{% block content %}
<div style="margin-bottom: 2rem;">
    <h1 style="font-size: 2rem; font-weight: 800; background: var(--bg-gradient); -webkit-background-clip: text; -webkit-text-fill-color: transparent; background-clip: text; margin-bottom: 0.5rem;">
        Investment Platform
    </h1>
    <p style="color: var(--text-secondary); font-size: 1.1rem;">Grow your wealth with smart investments</p>
</div>

<div class="card">
    <div class="card-header">
        <h2 class="card-title">
            <i class="fas fa-chart-line"></i>
            Make Investment
        </h2>
    </div>
    
    <form method="POST">
        <div style="display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 1rem; margin-bottom: 1.5rem;">
            <div class="form-group">
                <label class="form-label">Asset</label>
                <select name="asset" class="form-select" required>
                    <option value="">Select Asset</option>
                    <option value="BTC">Bitcoin (BTC)</option>
                    <option value="ETH">Ethereum (ETH)</option>
                    <option value="AAPL">Apple Inc. (AAPL)</option>
                    <option value="TSLA">Tesla Inc. (TSLA)</option>
                    <option value="SPY">S&P 500 ETF (SPY)</option>
                </select>
            </div>
            
            <div class="form-group">
                <label class="form-label">Investment Type</label>
                <select name="investment_type" class="form-select" required>
                    <option value="">Select Type</option>
                    <option value="buy">Buy</option>
                    <option value="sell">Sell</option>
                </select>
            </div>
            
            <div class="form-group">
                <label class="form-label">Amount ($)</label>
                <input type="number" name="amount" class="form-input" step="0.01" min="1" required placeholder="0.00">
            </div>
        </div>
        
        <button type="submit" class="btn btn-primary">
            <i class="fas fa-chart-line"></i>
            Execute Investment
        </button>
    </form>
</div>

<div class="stats-grid">
    <div class="stat-card">
        <div class="stat-value">$8,450</div>
        <div class="stat-label">Investment Portfolio</div>
        <div class="stat-change up">
            <i class="fas fa-trending-up"></i> +15.2%
        </div>
    </div>
    
    <div class="stat-card">
        <div class="stat-value">12</div>
        <div class="stat-label">Active Positions</div>
        <div class="stat-change up">
            <i class="fas fa-plus"></i> +2 this month
        </div>
    </div>
    
    <div class="stat-card">
        <div class="stat-value">$1,240</div>
        <div class="stat-label">Total Gains</div>
        <div class="stat-change up">
            <i class="fas fa-dollar-sign"></i> +$340 this week
        </div>
    </div>
</div>
{% endblock %}''',

        'fintech_profile.html': '''{% extends "fintech_base.html" %}
{% block title %}Profile - FinPulse{% endblock %}
{% block content %}
<div style="margin-bottom: 2rem;">
    <h1 style="font-size: 2rem; font-weight: 800; background: var(--bg-gradient); -webkit-background-clip: text; -webkit-text-fill-color: transparent; background-clip: text; margin-bottom: 0.5rem;">
        My Profile
    </h1>
    <p style="color: var(--text-secondary); font-size: 1.1rem;">Manage your account information</p>
</div>

<div class="stats-grid">
    <div class="stat-card">
        <div class="stat-value">${{ "%.2f"|format(balance) }}</div>
        <div class="stat-label">Account Balance</div>
    </div>
    
    <div class="stat-card">
        <div class="stat-value">{{ account_number }}</div>
        <div class="stat-label">Account Number</div>
    </div>
</div>

<div class="card">
    <div class="card-header">
        <h2 class="card-title">
            <i class="fas fa-user-edit"></i>
            Update Profile
        </h2>
    </div>
    
    <form method="POST">
        <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 1.5rem;">
            <div class="form-group">
                <label class="form-label">Full Name</label>
                <input type="text" name="full_name" value="{{ full_name or '' }}" class="form-input" maxlength="100">
            </div>
            
            <div class="form-group">
                <label class="form-label">Email</label>
                <input type="email" value="{{ email or '' }}" class="form-input" disabled style="opacity: 0.6;">
                <small>Email cannot be changed</small>
            </div>
        </div>
        
        <div class="form-group">
            <label class="form-label">Phone Number</label>
            <input type="tel" name="phone" value="{{ phone or '' }}" class="form-input" placeholder="+1 (555) 123-4567">
        </div>
        
        <div class="form-group">
            <label class="form-label">Address</label>
            <textarea name="address" class="form-textarea" rows="3" maxlength="200">{{ address or '' }}</textarea>
        </div>
        
        <div class="form-group">
            <label class="form-label">SSN (Encrypted)</label>
            <input type="password" name="ssn" class="form-input" placeholder="Update SSN">
            {% if ssn %}
            <small style="color: var(--accent-success);">Current: {{ ssn }}</small>
            {% endif %}
        </div>
        
        <button type="submit" class="btn btn-primary">
            <i class="fas fa-save"></i>
            Update Profile
        </button>
    </form>
</div>
{% endblock %}''',

        'fintech_upload.html': '''{% extends "fintech_base.html" %}
{% block title %}Upload Files - FinPulse{% endblock %}
{% block content %}
<div style="margin-bottom: 2rem;">
    <h1 style="font-size: 2rem; font-weight: 800; background: var(--bg-gradient); -webkit-background-clip: text; -webkit-text-fill-color: transparent; background-clip: text; margin-bottom: 0.5rem;">
        Secure File Upload
    </h1>
    <p style="color: var(--text-secondary); font-size: 1.1rem;">Upload your documents safely with enterprise-grade security</p>
</div>

<!-- Security Notice -->
<div class="card" style="background: linear-gradient(135deg, rgba(245, 101, 101, 0.1) 0%, rgba(245, 101, 101, 0.05) 100%); border-left: 4px solid var(--accent-danger); margin-bottom: 2rem;">
    <div style="display: flex; align-items: center; gap: 1rem;">
        <i class="fas fa-shield-alt" style="font-size: 2.5rem; color: var(--accent-danger);"></i>
        <div>
            <h3 style="color: var(--accent-danger); margin-bottom: 0.5rem; font-weight: 700;">
                <i class="fas fa-exclamation-triangle"></i> Security Protection Active
            </h3>
            <p style="color: var(--text-primary); margin: 0; line-height: 1.6;">
                For your protection, executable files (.exe, .bat, .com, .scr, .msi, etc.) and compressed archives are blocked. 
                Only safe document formats (PDF, JPG, PNG, JPEG) are permitted. All uploads are scanned for malicious content.
            </p>
        </div>
    </div>
</div>

<!-- Upload Form -->
<div class="card">
    <div class="card-header">
        <h2 class="card-title">
            <i class="fas fa-cloud-upload-alt"></i>
            Document Upload
        </h2>
    </div>
    
    <form method="POST" enctype="multipart/form-data">
        <div class="form-group">
            <label class="form-label">
                <i class="fas fa-file-upload"></i> Select Document
            </label>
            <input type="file" name="file" class="form-input" 
                   accept=".pdf,.jpg,.jpeg,.png" 
                   required
                   onchange="showFileInfo(this)"
                   style="padding: 1.5rem; border: 3px dashed var(--border-color); text-align: center; cursor: pointer;">
            <small style="color: var(--text-muted); margin-top: 0.75rem; display: block;">
                <i class="fas fa-info-circle"></i> 
                Supported formats: PDF, JPG, JPEG, PNG | Maximum size: 16MB
            </small>
        </div>
        
        <!-- File Info Display -->
        <div id="fileInfo" style="display: none; background: rgba(102, 126, 234, 0.1); 
                                   padding: 1.5rem; border-radius: var(--radius); margin: 1.5rem 0;
                                   border-left: 4px solid var(--accent-primary);">
            <h4 style="color: var(--accent-primary); margin-bottom: 1rem; font-weight: 600;">
                <i class="fas fa-file-alt"></i> File Information
            </h4>
            <div id="fileDetails"></div>
        </div>
        
        <button type="submit" class="btn btn-primary" style="width: 100%;" id="uploadBtn" disabled>
            <i class="fas fa-shield-check"></i> Upload Securely
        </button>
    </form>
</div>

<!-- File Type Information -->
<div class="card">
    <div class="card-header">
        <h2 class="card-title">
            <i class="fas fa-info-circle"></i>
            Supported File Types
        </h2>
    </div>
    
    <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 1.5rem;">
        <div class="file-type-card">
            <i class="fas fa-file-pdf" style="font-size: 2.5rem; color: #e74c3c; margin-bottom: 1rem;"></i>
            <h4 style="color: var(--text-primary); margin-bottom: 0.5rem;">PDF Documents</h4>
            <p style="color: var(--text-muted); font-size: 0.9rem;">Portable Document Format files</p>
        </div>
        
        <div class="file-type-card">
            <i class="fas fa-file-image" style="font-size: 2.5rem; color: #3498db; margin-bottom: 1rem;"></i>
            <h4 style="color: var(--text-primary); margin-bottom: 0.5rem;">Images</h4>
            <p style="color: var(--text-muted); font-size: 0.9rem;">JPG, JPEG, PNG formats</p>
        </div>
        
        <div class="file-type-card">
            <i class="fas fa-shield-check" style="font-size: 2.5rem; color: var(--accent-success); margin-bottom: 1rem;"></i>
            <h4 style="color: var(--text-primary); margin-bottom: 0.5rem;">Secure Upload</h4>
            <p style="color: var(--text-muted); font-size: 0.9rem;">All files are virus scanned</p>
        </div>
        
        <div class="file-type-card">
            <i class="fas fa-lock" style="font-size: 2.5rem; color: var(--accent-primary); margin-bottom: 1rem;"></i>
            <h4 style="color: var(--text-primary); margin-bottom: 0.5rem;">Encrypted Storage</h4>
            <p style="color: var(--text-muted); font-size: 0.9rem;">Files stored with AES-256 encryption</p>
        </div>
    </div>
</div>

<!-- Blocked Files Warning -->
<div class="card" style="background: linear-gradient(135deg, rgba(237, 137, 54, 0.1) 0%, rgba(237, 137, 54, 0.05) 100%); border-left: 4px solid var(--accent-warning);">
    <div class="card-header">
        <h2 class="card-title" style="color: var(--accent-warning);">
            <i class="fas fa-ban"></i>
            Blocked File Types (Security Protection)
        </h2>
    </div>
    <p style="color: var(--text-primary); margin-bottom: 1.5rem; line-height: 1.6;">
        The following file types are blocked to protect against malware and security threats:
    </p>
    <div style="display: flex; flex-wrap: wrap; gap: 0.75rem;">
        <span class="blocked-badge">.exe</span>
        <span class="blocked-badge">.bat</span>
        <span class="blocked-badge">.com</span>
        <span class="blocked-badge">.scr</span>
        <span class="blocked-badge">.pif</span>
        <span class="blocked-badge">.msi</span>
        <span class="blocked-badge">.jar</span>
        <span class="blocked-badge">.js</span>
        <span class="blocked-badge">.vbs</span>
        <span class="blocked-badge">.ps1</span>
        <span class="blocked-badge">.sh</span>
        <span class="blocked-badge">.cmd</span>
        <span class="blocked-badge">.app</span>
        <span class="blocked-badge">.deb</span>
        <span class="blocked-badge">.dmg</span>
        <span class="blocked-badge">.pkg</span>
        <span class="blocked-badge">.rpm</span>
    </div>
</div>

<style>
    .file-type-card {
        background: var(--bg-secondary);
        border: 2px solid var(--border-color);
        border-radius: var(--radius);
        padding: 2rem;
        text-align: center;
        transition: all 0.3s ease;
        position: relative;
        overflow: hidden;
    }
    
    .file-type-card::before {
        content: '';
        position: absolute;
        top: 0;
        left: 0;
        right: 0;
        bottom: 0;
        background: var(--bg-gradient);
        opacity: 0;
        transition: opacity 0.3s ease;
    }
    
    .file-type-card:hover {
        transform: translateY(-5px);
        box-shadow: var(--shadow-lg);
        border-color: var(--accent-primary);
    }
    
    .file-type-card:hover::before {
        opacity: 0.1;
    }
    
    .file-type-card h4,
    .file-type-card p,
    .file-type-card i {
        position: relative;
        z-index: 1;
    }
    
    .blocked-badge {
        background: rgba(245, 101, 101, 0.15);
        color: var(--accent-danger);
        padding: 0.5rem 1rem;
        border-radius: 20px;
        font-size: 0.85rem;
        font-weight: 600;
        font-family: 'Inter', monospace;
        border: 1px solid rgba(245, 101, 101, 0.3);
    }
    
    .form-input[type="file"] {
        transition: all 0.3s ease;
    }
    
    .form-input[type="file"]:hover {
        border-color: var(--accent-primary);
        background: rgba(102, 126, 234, 0.05);
    }
</style>

<script>
    function showFileInfo(input) {
        const fileInfo = document.getElementById('fileInfo');
        const fileDetails = document.getElementById('fileDetails');
        const uploadBtn = document.getElementById('uploadBtn');
        
        if (input.files && input.files[0]) {
            const file = input.files[0];
            const fileName = file.name;
            const fileSize = (file.size / (1024 * 1024)).toFixed(2); // Convert to MB
            const fileType = file.type || 'Unknown';
            const fileExtension = fileName.split('.').pop().toLowerCase();
            
            // Check if file type is allowed
            const allowedExtensions = ['pdf', 'jpg', 'jpeg', 'png'];
            const blockedExtensions = ['exe', 'bat', 'com', 'scr', 'pif', 'msi', 'jar', 'js', 'vbs', 'ps1', 'sh', 'cmd', 'app', 'deb', 'dmg', 'pkg', 'rpm'];
            
            let statusIcon = '';
            let statusColor = '';
            let statusText = '';
            let allowUpload = true;
            
            if (blockedExtensions.includes(fileExtension)) {
                statusIcon = 'fas fa-times-circle';
                statusColor = 'var(--accent-danger)';
                statusText = 'BLOCKED - Security Risk';
                allowUpload = false;
            } else if (allowedExtensions.includes(fileExtension)) {
                statusIcon = 'fas fa-check-circle';
                statusColor = 'var(--accent-success)';
                statusText = 'ALLOWED - Safe File Type';
            } else {
                statusIcon = 'fas fa-exclamation-circle';
                statusColor = 'var(--accent-warning)';
                statusText = 'UNKNOWN TYPE - Not Permitted';
                allowUpload = false;
            }
            
            // Check file size
            if (file.size > 16 * 1024 * 1024) { // 16MB
                statusIcon = 'fas fa-times-circle';
                statusColor = 'var(--accent-danger)';
                statusText = 'TOO LARGE (Max 16MB)';
                allowUpload = false;
            }
            
            fileDetails.innerHTML = `
                <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 1.5rem;">
                    <div style="padding: 1rem; background: var(--bg-secondary); border-radius: var(--radius); border: 1px solid var(--border-color);">
                        <strong style="color: var(--accent-primary);">File Name:</strong><br>
                        <span style="word-break: break-all; color: var(--text-primary);">${fileName}</span>
                    </div>
                    <div style="padding: 1rem; background: var(--bg-secondary); border-radius: var(--radius); border: 1px solid var(--border-color);">
                        <strong style="color: var(--accent-primary);">File Size:</strong><br>
                        <span style="color: var(--text-primary);">${fileSize} MB</span>
                    </div>
                    <div style="padding: 1rem; background: var(--bg-secondary); border-radius: var(--radius); border: 1px solid var(--border-color);">
                        <strong style="color: var(--accent-primary);">File Type:</strong><br>
                        <span style="color: var(--text-primary);">${fileType}</span>
                    </div>
                    <div style="padding: 1rem; background: var(--bg-secondary); border-radius: var(--radius); border: 1px solid var(--border-color);">
                        <strong style="color: var(--accent-primary);">Security Status:</strong><br>
                        <span style="color: ${statusColor}; font-weight: 600;">
                            <i class="${statusIcon}"></i> ${statusText}
                        </span>
                    </div>
                </div>
            `;
            
            fileInfo.style.display = 'block';
            uploadBtn.disabled = !allowUpload;
            
            if (allowUpload) {
                uploadBtn.style.opacity = '1';
                uploadBtn.style.cursor = 'pointer';
                uploadBtn.innerHTML = '<i class="fas fa-shield-check"></i> Upload Securely';
            } else {
                uploadBtn.style.opacity = '0.6';
                uploadBtn.style.cursor = 'not-allowed';
                uploadBtn.innerHTML = '<i class="fas fa-ban"></i> Upload Blocked';
            }
        }
    }
</script>
{% endblock %}''',

        'fintech_audit.html': '''{% extends "fintech_base.html" %}
{% block title %}Activity Logs - FinPulse{% endblock %}
{% block content %}
<div style="margin-bottom: 2rem;">
    <h1 style="font-size: 2rem; font-weight: 800; background: var(--bg-gradient); -webkit-background-clip: text; -webkit-text-fill-color: transparent; background-clip: text; margin-bottom: 0.5rem;">
        Activity Logs
    </h1>
    <p style="color: var(--text-secondary); font-size: 1.1rem;">Track all your account activities and security events</p>
</div>

<!-- Activity Log Table -->
<div class="card">
    <div class="card-header">
        <h2 class="card-title">
            <i class="fas fa-clipboard-list"></i>
            Recent Activity
        </h2>
        <span style="background: var(--bg-gradient); color: white; padding: 0.5rem 1rem; border-radius: 20px; font-size: 0.85rem; font-weight: 600;">
            {{ logs|length if logs else 0 }} records
        </span>
    </div>
    
    {% if logs and logs|length > 0 %}
    <div style="overflow-x: auto;">
        <table style="margin-top: 0;">
            <thead>
                <tr>
                    <th style="padding: 1rem; font-weight: 600; font-size: 0.9rem; text-transform: uppercase; letter-spacing: 0.5px;">
                        <i class="fas fa-tag"></i> ACTION
                    </th>
                    <th style="padding: 1rem; font-weight: 600; font-size: 0.9rem; text-transform: uppercase; letter-spacing: 0.5px;">
                        <i class="fas fa-info-circle"></i> DETAILS
                    </th>
                    <th style="padding: 1rem; font-weight: 600; font-size: 0.9rem; text-transform: uppercase; letter-spacing: 0.5px;">
                        <i class="fas fa-globe"></i> IP ADDRESS
                    </th>
                    <th style="padding: 1rem; font-weight: 600; font-size: 0.9rem; text-transform: uppercase; letter-spacing: 0.5px;">
                        <i class="fas fa-clock"></i> TIMESTAMP
                    </th>
                </tr>
            </thead>
            <tbody>
                {% for log in logs %}
                <tr style="transition: all 0.2s ease;">
                    <td style="padding: 1rem;">
                        {% set action = log[0] if log|length > 0 else 'UNKNOWN' %}
                        {% if 'LOGIN_SUCCESS' in action %}
                            {% set badge_style = 'badge-success' %}
                            {% set icon = 'fas fa-sign-in-alt' %}
                        {% elif 'DASHBOARD_ACCESS' in action %}
                            {% set badge_style = 'badge-info' %}
                            {% set icon = 'fas fa-home' %}
                        {% elif 'LOGOUT' in action %}
                            {% set badge_style = 'badge-info' %}
                            {% set icon = 'fas fa-sign-out-alt' %}
                        {% elif 'AUDIT_ACCESSED' in action %}
                            {% set badge_style = 'badge-info' %}
                            {% set icon = 'fas fa-shield-alt' %}
                        {% elif 'TRANSACTION' in action %}
                            {% set badge_style = 'badge-warning' %}
                            {% set icon = 'fas fa-exchange-alt' %}
                        {% elif 'INVESTMENT' in action %}
                            {% set badge_style = 'badge-warning' %}
                            {% set icon = 'fas fa-chart-line' %}
                        {% elif 'PROFILE' in action %}
                            {% set badge_style = 'badge-info' %}
                            {% set icon = 'fas fa-user-edit' %}
                        {% elif 'FILE' in action %}
                            {% set badge_style = 'badge-success' %}
                            {% set icon = 'fas fa-upload' %}
                        {% elif 'BLOCKED' in action or 'FAILED' in action %}
                            {% set badge_style = 'badge-danger' %}
                            {% set icon = 'fas fa-times-circle' %}
                        {% else %}
                            {% set badge_style = 'badge-info' %}
                            {% set icon = 'fas fa-circle' %}
                        {% endif %}
                        
                        <span class="badge {{ badge_style }}" style="display: inline-flex; align-items: center; gap: 0.5rem; padding: 0.6rem 1rem; font-size: 0.8rem;">
                            <i class="{{ icon }}"></i>
                            {{ action }}
                        </span>
                    </td>
                    <td style="padding: 1rem; color: var(--text-primary);">
                        {{ log[1] if log|length > 1 else 'No details' }}
                    </td>
                    <td style="padding: 1rem;">
                        <code style="background: rgba(102, 126, 234, 0.1); color: var(--accent-primary); padding: 0.4rem 0.8rem; border-radius: 6px; font-family: 'Inter', monospace; font-size: 0.85rem; font-weight: 600;">
                            {{ log[2] if log|length > 2 else '127.0.0.1' }}
                        </code>
                    </td>
                    <td style="padding: 1rem; color: var(--text-secondary); font-size: 0.9rem;">
                        <i class="fas fa-calendar-alt" style="margin-right: 0.5rem; color: var(--accent-primary);"></i>
                        {{ log[3] if log|length > 3 else 'Unknown' }}
                    </td>
                </tr>
                {% endfor %}
            </tbody>
        </table>
    </div>
    
    <!-- Export Options -->
    <div style="margin-top: 2rem; padding-top: 1.5rem; border-top: 2px solid var(--border-color); display: flex; gap: 1rem; justify-content: flex-end;">
        <button class="btn btn-secondary" onclick="exportToCSV()">
            <i class="fas fa-file-csv"></i> Export CSV
        </button>
        <button class="btn btn-secondary" onclick="window.print()">
            <i class="fas fa-print"></i> Print Report
        </button>
    </div>
    
    {% else %}
    <div style="text-align: center; padding: 4rem 2rem;">
        <i class="fas fa-inbox" style="font-size: 4rem; color: var(--text-muted); opacity: 0.5; margin-bottom: 1.5rem;"></i>
        <h3 style="color: var(--text-secondary); margin-bottom: 0.75rem; font-size: 1.5rem;">No activities found</h3>
        <p style="color: var(--text-muted); margin-bottom: 2rem; font-size: 1.1rem;">
            Start using FinPulse to see your activity logs here
        </p>
        <a href="{{ url_for('dashboard') }}" class="btn btn-primary">
            <i class="fas fa-home"></i> Go to Dashboard
        </a>
    </div>
    {% endif %}
</div>

<style>
    table tbody tr:hover {
        background: rgba(102, 126, 234, 0.05);
        transform: translateX(5px);
    }
    
    @media print {
        .btn, .card-header { display: none !important; }
        body { background: white !important; color: black !important; }
        .card { border: 1px solid #ccc !important; background: white !important; box-shadow: none !important; }
    }
    
    @media (max-width: 768px) {
        table {
            font-size: 0.8rem;
        }
        
        table th, table td {
            padding: 0.5rem;
        }
        
        .badge {
            font-size: 0.7rem !important;
            padding: 0.4rem 0.6rem !important;
        }
    }
</style>

<script>
    function exportToCSV() {
        const table = document.querySelector('table');
        if (!table) {
            alert('No data to export');
            return;
        }
        
        let csv = [];
        const rows = table.querySelectorAll('tr');
        
        for (let i = 0; i < rows.length; i++) {
            const row = [], cols = rows[i].querySelectorAll('td, th');
            for (let j = 0; j < cols.length; j++) {
                let text = cols[j].innerText.replace(/"/g, '""');
                // Remove icon text and extra whitespace
                text = text.replace(/[\uf000-\uf8ff]/g, '').trim();
                row.push('"' + text + '"');
            }
            csv.push(row.join(','));
        }
        
        const csvFile = new Blob([csv.join('\\n')], { type: 'text/csv' });
        const downloadLink = document.createElement('a');
        downloadLink.download = 'finpulse_activity_logs_' + new Date().toISOString().split('T')[0] + '.csv';
        downloadLink.href = window.URL.createObjectURL(csvFile);
        downloadLink.style.display = 'none';
        document.body.appendChild(downloadLink);
        downloadLink.click();
        document.body.removeChild(downloadLink);
    }
    
    // Add page load animation
    document.addEventListener('DOMContentLoaded', function() {
        const table = document.querySelector('table');
        if (table) {
            const rows = table.querySelectorAll('tbody tr');
            rows.forEach((row, index) => {
                row.style.opacity = '0';
                row.style.transform = 'translateY(20px)';
                setTimeout(() => {
                    row.style.transition = 'opacity 0.4s ease, transform 0.4s ease';
                    row.style.opacity = '1';
                    row.style.transform = 'translateY(0)';
                }, index * 50);
            });
        }
    });
    
    // Auto-refresh every 30 seconds
    setTimeout(() => {
        window.location.reload();
    }, 30000);
</script>
{% endblock %}''',
    }

    for filename, content in templates.items():
        with open(f'templates/{filename}', 'w', encoding='utf-8') as f:
            f.write(content)

if __name__ == '__main__':
    init_database()
    create_templates()
    app.run(debug=True, host='0.0.0.0', port=5000)