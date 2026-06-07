"""
HIMOYALANGAN (SECURE) MARSHRУТLAR
Bu modul WAF va boshqa himoya mexanizmlari bilan ishlaydi.
Diplom ishida "himoyalangan tizim" sifatida ko'rsatiladi.
"""

from flask import Blueprint, request, render_template, jsonify
from models.database import db, User, Product, AttackLog, BlockedIP
from waf.engine import WAFEngine
from datetime import datetime
import time

secure_bp = Blueprint('secure', __name__)
waf = WAFEngine()


@secure_bp.route('/')
def index():
    """Himoyalangan tizim bosh sahifasi"""
    return render_template('secure/index.html')


@secure_bp.before_request
def check_waf():
    """Har bir so'rovni WAF orqali tekshirish"""
    client_ip = request.remote_addr
    blocked = BlockedIP.query.filter_by(ip_address=client_ip).first()

    if blocked:
        if blocked.is_permanent or (blocked.expires_at and blocked.expires_at > datetime.utcnow()):
            return jsonify({
                'status': 'blocked',
                'message': 'Sizning IP manzilingiz bloklangan!',
                'reason': blocked.reason,
                'blocked_at': blocked.blocked_at.isoformat()
            }), 403

    # Barcha parametrlarni WAF orqali tekshirish
    all_params = {}
    all_params.update(request.args.to_dict())
    if request.form:
        all_params.update(request.form.to_dict())

    for param_name, param_value in all_params.items():
        is_attack, attack_info = waf.detect(param_value)

        if is_attack:
            attack_log = AttackLog(
                ip_address=client_ip,
                attack_type=attack_info['type'],
                payload=param_value,
                endpoint=request.path,
                blocked=True,
                severity=attack_info['severity'],
                user_agent=request.headers.get('User-Agent', 'Unknown')
            )
            db.session.add(attack_log)

            existing_block = BlockedIP.query.filter_by(ip_address=client_ip).first()
            if existing_block:
                existing_block.attack_count += 1
                if existing_block.attack_count >= 5:
                    existing_block.is_permanent = True
            else:
                from datetime import timedelta
                new_block = BlockedIP(
                    ip_address=client_ip,
                    reason=f"SQL Injection hujumi aniqlandi: {attack_info['type']}",
                    expires_at=datetime.utcnow() + timedelta(seconds=300)
                )
                db.session.add(new_block)

            db.session.commit()

            return jsonify({
                'status': 'blocked',
                'message': 'Hujum aniqlandi va bloklandi!',
                'attack_type': attack_info['type'],
                'severity': attack_info['severity'],
                'details': attack_info['description'],
                'your_ip': client_ip,
                'protected': True
            }), 403


@secure_bp.route('/login', methods=['GET', 'POST'])
def login():
    """HIMOYALANGAN LOGIN - Parameterized queries + WAF"""
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '').strip()

        if not username or not password:
            return jsonify({
                'status': 'error',
                'message': 'Username va password kiritilishi shart!',
                'protected': True
            })

        if len(username) > 50 or len(password) > 100:
            return jsonify({
                'status': 'error',
                'message': 'Kiritilgan ma\'lumot juda uzun!',
                'protected': True
            })

        # HIMOYALANGAN - Parameterized query (ORM)
        user = User.query.filter_by(username=username).first()

        if user and user.password == password:
            return jsonify({
                'status': 'success',
                'message': f'Xush kelibsiz, {user.username}!',
                'method': 'Parameterized Query (ORM)',
                'protected': True
            })
        else:
            return jsonify({
                'status': 'error',
                'message': 'Noto\'g\'ri login yoki parol',
                'method': 'Parameterized Query (ORM)',
                'protected': True
            })

    return render_template('secure/login.html')


@secure_bp.route('/search', methods=['GET'])
def search():
    """HIMOYALANGAN QIDIRUV - ORM + WAF"""
    search_query = request.args.get('q', '').strip()

    if not search_query:
        return render_template('secure/search.html', products=[], query='')

    if len(search_query) > 100:
        return jsonify({
            'status': 'error',
            'message': 'Qidiruv so\'rovi juda uzun!',
            'protected': True
        })

    # HIMOYALANGAN - Parameterized query (ORM)
    products = Product.query.filter(
        db.or_(
            Product.name.ilike(f'%{search_query}%'),
            Product.description.ilike(f'%{search_query}%')
        )
    ).all()

    results = [{
        'id': p.id,
        'name': p.name,
        'description': p.description,
        'price': p.price,
        'category': p.category
    } for p in products]

    return render_template('secure/search.html',
                           products=results,
                           query=search_query)
