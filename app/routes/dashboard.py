"""
MONITORING DASHBOARD
Hujumlarni kuzatish, statistika va boshqaruv paneli.
"""

from flask import Blueprint, render_template, jsonify, request
from models.database import db, AttackLog, BlockedIP, RequestLog
from datetime import datetime, timedelta
from sqlalchemy import func

dashboard_bp = Blueprint('dashboard', __name__)


@dashboard_bp.route('/')
def index():
    """Asosiy dashboard sahifasi"""
    return render_template('dashboard/index.html')


@dashboard_bp.route('/api/stats')
def get_stats():
    """Umumiy statistika"""
    total_attacks = AttackLog.query.count()
    blocked_attacks = AttackLog.query.filter_by(blocked=True).count()
    blocked_ips = BlockedIP.query.count()
    total_requests = RequestLog.query.count()

    today = datetime.utcnow().date()
    today_attacks = AttackLog.query.filter(
        func.date(AttackLog.timestamp) == today
    ).count()

    last_24h = datetime.utcnow() - timedelta(hours=24)
    recent_attacks = AttackLog.query.filter(
        AttackLog.timestamp >= last_24h
    ).count()

    return jsonify({
        'total_attacks': total_attacks,
        'blocked_attacks': blocked_attacks,
        'blocked_ips': blocked_ips,
        'total_requests': total_requests,
        'today_attacks': today_attacks,
        'recent_attacks_24h': recent_attacks,
        'protection_rate': round((blocked_attacks / max(total_attacks, 1)) * 100, 1)
    })


@dashboard_bp.route('/api/attacks')
def get_attacks():
    """Hujumlar ro'yxati"""
    page = request.args.get('page', 1, type=int)
    per_page = request.args.get('per_page', 20, type=int)

    attacks = AttackLog.query.order_by(
        AttackLog.timestamp.desc()
    ).paginate(page=page, per_page=per_page, error_out=False)

    return jsonify({
        'attacks': [{
            'id': a.id,
            'timestamp': a.timestamp.isoformat(),
            'ip_address': a.ip_address,
            'attack_type': a.attack_type,
            'payload': a.payload[:200],
            'endpoint': a.endpoint,
            'blocked': a.blocked,
            'severity': a.severity
        } for a in attacks.items],
        'total': attacks.total,
        'pages': attacks.pages,
        'current_page': page
    })


@dashboard_bp.route('/api/attacks/by-type')
def attacks_by_type():
    """Hujum turlari bo'yicha statistika"""
    results = db.session.query(
        AttackLog.attack_type,
        func.count(AttackLog.id).label('count')
    ).group_by(AttackLog.attack_type).all()

    return jsonify({
        'data': [{'type': r[0], 'count': r[1]} for r in results]
    })


@dashboard_bp.route('/api/attacks/by-severity')
def attacks_by_severity():
    """Hujum darajalari bo'yicha statistika"""
    results = db.session.query(
        AttackLog.severity,
        func.count(AttackLog.id).label('count')
    ).group_by(AttackLog.severity).all()

    return jsonify({
        'data': [{'severity': r[0], 'count': r[1]} for r in results]
    })


@dashboard_bp.route('/api/attacks/timeline')
def attacks_timeline():
    """Hujumlar vaqt bo'yicha (oxirgi 7 kun)"""
    week_ago = datetime.utcnow() - timedelta(days=7)

    results = db.session.query(
        func.date(AttackLog.timestamp).label('date'),
        func.count(AttackLog.id).label('count')
    ).filter(
        AttackLog.timestamp >= week_ago
    ).group_by(
        func.date(AttackLog.timestamp)
    ).order_by(
        func.date(AttackLog.timestamp)
    ).all()

    return jsonify({
        'data': [{'date': str(r[0]), 'count': r[1]} for r in results]
    })


@dashboard_bp.route('/api/blocked-ips')
def get_blocked_ips():
    """Bloklangan IP lar ro'yxati"""
    ips = BlockedIP.query.order_by(BlockedIP.blocked_at.desc()).all()

    return jsonify({
        'blocked_ips': [{
            'id': ip.id,
            'ip_address': ip.ip_address,
            'reason': ip.reason,
            'blocked_at': ip.blocked_at.isoformat(),
            'is_permanent': ip.is_permanent,
            'attack_count': ip.attack_count
        } for ip in ips]
    })


@dashboard_bp.route('/api/unblock/<int:ip_id>', methods=['POST'])
def unblock_ip(ip_id):
    """IP ni blokdan chiqarish"""
    blocked_ip = BlockedIP.query.get_or_404(ip_id)
    db.session.delete(blocked_ip)
    db.session.commit()

    return jsonify({
        'status': 'success',
        'message': f'{blocked_ip.ip_address} blokdan chiqarildi'
    })


@dashboard_bp.route('/api/top-attackers')
def top_attackers():
    """Eng ko'p hujum qilgan IP lar"""
    results = db.session.query(
        AttackLog.ip_address,
        func.count(AttackLog.id).label('attack_count')
    ).group_by(
        AttackLog.ip_address
    ).order_by(
        func.count(AttackLog.id).desc()
    ).limit(10).all()

    return jsonify({
        'data': [{'ip': r[0], 'count': r[1]} for r in results]
    })
