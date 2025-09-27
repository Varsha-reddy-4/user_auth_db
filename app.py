# app.py
import os
from flask import Flask, render_template, request, redirect, url_for, session, flash
from werkzeug.security import generate_password_hash, check_password_hash
from dotenv import load_dotenv
import mysql.connector
from mysql.connector import Error

# load .env values
load_dotenv()

DB_HOST = os.getenv('DB_HOST', 'localhost')
DB_USER = os.getenv('DB_USER', 'root')
DB_PASSWORD = os.getenv('DB_PASSWORD', '')
DB_NAME = os.getenv('DB_NAME', 'user_auth_db')

app = Flask(__name__)
app.secret_key = os.getenv('SECRET_KEY', 'dev-secret-key')  # replace in .env for production


def get_db_connection():
    """
    Returns a mysql.connector connection.
    Adjust auth_plugin if your MySQL needs it (some Windows installs require 'mysql_native_password').
    """
    return mysql.connector.connect(
        host=DB_HOST,
        user=DB_USER,
        password=DB_PASSWORD,
        database=DB_NAME
    )


@app.route('/')
def index():
    if session.get('user_id'):
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))


@app.route('/signup', methods=['GET', 'POST'])
def signup():
    if request.method == 'POST':
        name = request.form.get('name')
        email = request.form.get('email')
        password = request.form.get('password')
        confirm = request.form.get('confirm')

        # Basic validation
        if not name or not email or not password:
            flash('Please fill out all fields', 'warning')
            return redirect(url_for('signup'))

        if password != confirm:
            flash('Passwords do not match', 'warning')
            return redirect(url_for('signup'))

        hashed = generate_password_hash(password)

        try:
            conn = get_db_connection()
            cursor = conn.cursor()
            # check existing email
            cursor.execute('SELECT id FROM users WHERE email = %s', (email,))
            if cursor.fetchone():
                cursor.close()
                conn.close()
                flash('Email already registered', 'warning')
                return redirect(url_for('signup'))

            # insert new user
            cursor.execute(
                'INSERT INTO users (name, email, password) VALUES (%s, %s, %s)',
                (name, email, hashed)
            )
            conn.commit()
            cursor.close()
            conn.close()

            flash('Account created! Please log in.', 'success')
            return redirect(url_for('login'))

        except Error as e:
            # database/connection error
            flash('Database error: ' + str(e), 'danger')
            return redirect(url_for('signup'))

    # GET request
    return render_template('signup.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email = request.form.get('email')
        password = request.form.get('password')

        if not email or not password:
            flash('Please provide email and password', 'warning')
            return redirect(url_for('login'))

        try:
            conn = get_db_connection()
            cursor = conn.cursor(dictionary=True)
            cursor.execute(
                'SELECT id, name, email, password FROM users WHERE email = %s',
                (email,)
            )
            user = cursor.fetchone()
            cursor.close()
            conn.close()

            if user and check_password_hash(user['password'], password):
                session['user_id'] = user['id']
                session['user_name'] = user['name']
                flash('Logged in successfully', 'success')
                return redirect(url_for('dashboard'))
            else:
                flash('Invalid credentials', 'danger')
                return redirect(url_for('login'))

        except Error as e:
            flash('Database error: ' + str(e), 'danger')
            return redirect(url_for('login'))

    # GET request
    return render_template('login.html')


@app.route('/dashboard')
def dashboard():
    if not session.get('user_id'):
        flash('Please login to access this page', 'warning')
        return redirect(url_for('login'))
    return render_template('dashboard.html', name=session.get('user_name'))


@app.route('/logout')
def logout():
    session.clear()
    flash('Logged out', 'info')
    return redirect(url_for('login'))


if __name__ == '__main__':
    # debug=True for development only
    app.run(debug=True)
