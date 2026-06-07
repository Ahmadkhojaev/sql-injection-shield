"""
ZAIF (VULNERABLE) MARSHRУТLAR
Bu modul ataylab zaif qilib yaratilgan - SQL Injection hujumlariga ochiq.
Diplom ishida "himoyasiz tizim" sifatida ko'rsatiladi.
"""

from flask import Blueprint, request, render_template, jsonify
from models.database import db
import sqlite3
import os

vulnerable_bp = Blueprint('vulnerable', __name__)

DATABASE_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), 'database.db')


def get_raw_connection():
    """Xom SQLite ulanishini olish (parametrlanmagan so'rovlar uchun)"""
    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    return conn


@vulnerable_bp.route('/')
def index():
    """Zaif tizim bosh sahifasi"""
    return render_template('vulnerable/index.html')


@vulnerable_bp.route('/login', methods=['GET', 'POST'])
def login():
    """
    ZAIF LOGIN - SQL Injection ga ochiq!
    Hujum misoli: username = ' OR '1'='1' --
    """
    if request.method == 'POST':
        username = request.form.get('username', '')
        password = request.form.get('password', '')

        # ZAIF KOD - string formatlash orqali SQL so'rov yaratish
        query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"

        try:
            conn = get_raw_connection()
            cursor = conn.cursor()
            cursor.execute(query)
            user = cursor.fetchone()
            conn.close()

            if user:
                return jsonify({
                    'status': 'success',
                    'message': f'Xush kelibsiz, {user["username"]}!',
                    'query_executed': query,
                    'vulnerable': True
                })
            else:
                return jsonify({
                    'status': 'error',
                    'message': 'Noto\'g\'ri login yoki parol',
                    'query_executed': query,
                    'vulnerable': True
                })
        except Exception as e:
            return jsonify({
                'status': 'error',
                'message': f'Xatolik: {str(e)}',
                'query_executed': query,
                'vulnerable': True
            })

    return render_template('vulnerable/login.html')


@vulnerable_bp.route('/search', methods=['GET'])
def search():
    """
    ZAIF QIDIRUV - SQL Injection ga ochiq!
    """
    search_query = request.args.get('q', '')

    if not search_query:
        return render_template('vulnerable/search.html', products=[], query='')

    # ZAIF KOD - parametrlanmagan so'rov
    query = f"SELECT * FROM products WHERE name LIKE '%{search_query}%' OR description LIKE '%{search_query}%'"

    try:
        conn = get_raw_connection()
        cursor = conn.cursor()
        cursor.execute(query)
        products = cursor.fetchall()
        conn.close()

        return render_template('vulnerable/search.html',
                               products=products,
                               query=search_query,
                               sql_query=query)
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': f'Xatolik: {str(e)}',
            'query_executed': query,
            'vulnerable': True
        })


@vulnerable_bp.route('/user/<user_id>')
def get_user(user_id):
    """ZAIF - ID orqali foydalanuvchi olish"""
    query = f"SELECT id, username, email, role FROM users WHERE id = {user_id}"

    try:
        conn = get_raw_connection()
        cursor = conn.cursor()
        cursor.execute(query)
        users = cursor.fetchall()
        conn.close()

        return jsonify({
            'status': 'success',
            'data': [dict(u) for u in users],
            'query_executed': query,
            'vulnerable': True
        })
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': f'Xatolik: {str(e)}',
            'query_executed': query,
            'vulnerable': True
        })
