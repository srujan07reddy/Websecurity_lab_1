from flask import Flask, render_template, request, redirect, url_for, session, flash
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
import datetime
import pyotp

app = Flask(__name__)
app.config.from_object('config.Config')
db = SQLAlchemy(app)

# ---------------------------
# Models
# ---------------------------
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(120), nullable=False)
    role = db.Column(db.String(20), default='user')
    mfa_secret = db.Column(db.String(32), nullable=True)
    is_mfa_enabled = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=datetime.datetime.utcnow)


class SecurityLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, default=datetime.datetime.utcnow)
    event_type = db.Column(db.String(50))
    username = db.Column(db.String(80))
    ip_address = db.Column(db.String(45))
    details = db.Column(db.Text)


# ---------------------------
# Initialize DB
# ---------------------------
with app.app_context():
    db.create_all()

    admin = User.query.filter_by(username='admin').first()

    if not admin:
        admin = User(
            username='admin',
            password_hash=generate_password_hash('admin123'),
            role='admin',
            mfa_secret=pyotp.random_base32(),
            is_mfa_enabled=True
        )
        db.session.add(admin)
        db.session.commit()
        print("Admin created: admin / admin123")
        print("Admin MFA Secret:", admin.mfa_secret)


# ---------------------------
# Routes
# ---------------------------
@app.route('/')
def index():
    return render_template('index.html')


@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        existing_user = User.query.filter_by(username=username).first()
        if existing_user:
            flash('Username already exists')
            return redirect(url_for('register'))

        new_user = User(
            username=username,
            password_hash=generate_password_hash(password),
            role='user',
            mfa_secret=pyotp.random_base32(),
            is_mfa_enabled=True
        )
        db.session.add(new_user)
        db.session.commit()

        flash('Registration successful! Please login.')
        return redirect(url_for('login'))

    return render_template('register.html')


# ---------------------------
# 🔐 SECURE LOGIN
# ---------------------------
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        # ✅ SAFE QUERY (ORM)
        user = User.query.filter_by(username=username).first()

        if user and check_password_hash(user.password_hash, password):

            # 🔐 Always enforce MFA
            if user.is_mfa_enabled:
                session.clear()
                session['temp_user_id'] = user.id
                return redirect(url_for('mfa'))

            session['user_id'] = user.id
            session['username'] = user.username
            session['role'] = user.role

            log_event('login_success', user.username, request.remote_addr, 'Login success')
            return redirect(url_for('dashboard'))

        else:
            log_event('login_failure', username, request.remote_addr, 'Invalid credentials')
            flash('Invalid username or password')

    return render_template('login.html')


# ---------------------------
# MFA ROUTE
# ---------------------------
@app.route('/mfa', methods=['GET', 'POST'])
def mfa():
    if 'temp_user_id' not in session:
        return redirect(url_for('login'))

    user = User.query.get(session['temp_user_id'])

    if request.method == 'POST':
        otp = request.form['otp']
        totp = pyotp.TOTP(user.mfa_secret)

        if totp.verify(otp):
            session['user_id'] = user.id
            session['username'] = user.username
            session['role'] = user.role

            session.pop('temp_user_id', None)

            log_event('mfa_success', user.username, request.remote_addr, 'MFA success')
            return redirect(url_for('dashboard'))
        else:
            log_event('mfa_failure', user.username, request.remote_addr, 'Invalid OTP')
            flash('Invalid OTP')

    return render_template('mfa.html')


@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    user = User.query.get(session['user_id'])
    return render_template('dashboard.html', user=user)


# ---------------------------
# 🔐 FIXED ACCESS CONTROL
# ---------------------------
@app.route('/admin')
def admin():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    # ✅ Proper RBAC
    if session.get('role') != 'admin':
        log_event('unauthorized_access', session.get('username'), request.remote_addr, 'Blocked admin access')
        return "Access Denied", 403

    users = User.query.all()
    logs = SecurityLog.query.order_by(SecurityLog.timestamp.desc()).limit(50).all()

    return render_template('admin.html', users=users, logs=logs)


@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('index'))


# ---------------------------
# Logging
# ---------------------------
def log_event(event_type, username, ip_address, details):
    log = SecurityLog(
        event_type=event_type,
        username=username or 'anonymous',
        ip_address=ip_address,
        details=details
    )
    db.session.add(log)
    db.session.commit()


# ---------------------------
# Run App
# ---------------------------
if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)