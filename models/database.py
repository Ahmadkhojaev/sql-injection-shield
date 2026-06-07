from flask_sqlalchemy import SQLAlchemy
from datetime import datetime

db = SQLAlchemy()


class User(db.Model):
    """Foydalanuvchilar jadvali"""
    __tablename__ = 'users'

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password = db.Column(db.String(200), nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    role = db.Column(db.String(20), default='user')
    is_active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def __repr__(self):
        return f'<User {self.username}>'


class Product(db.Model):
    """Mahsulotlar jadvali (test uchun)"""
    __tablename__ = 'products'

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text)
    price = db.Column(db.Float, nullable=False)
    category = db.Column(db.String(100))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def __repr__(self):
        return f'<Product {self.name}>'


class AttackLog(db.Model):
    """Hujumlar logi"""
    __tablename__ = 'attack_logs'

    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    ip_address = db.Column(db.String(50), nullable=False)
    attack_type = db.Column(db.String(100), nullable=False)
    payload = db.Column(db.Text, nullable=False)
    endpoint = db.Column(db.String(200))
    blocked = db.Column(db.Boolean, default=True)
    severity = db.Column(db.String(20), default='medium')
    user_agent = db.Column(db.String(500))

    def __repr__(self):
        return f'<AttackLog {self.attack_type} from {self.ip_address}>'


class BlockedIP(db.Model):
    """Bloklangan IP manzillar"""
    __tablename__ = 'blocked_ips'

    id = db.Column(db.Integer, primary_key=True)
    ip_address = db.Column(db.String(50), unique=True, nullable=False)
    reason = db.Column(db.String(200))
    blocked_at = db.Column(db.DateTime, default=datetime.utcnow)
    expires_at = db.Column(db.DateTime)
    is_permanent = db.Column(db.Boolean, default=False)
    attack_count = db.Column(db.Integer, default=1)

    def __repr__(self):
        return f'<BlockedIP {self.ip_address}>'


class RequestLog(db.Model):
    """Barcha so'rovlar logi"""
    __tablename__ = 'request_logs'

    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    ip_address = db.Column(db.String(50))
    method = db.Column(db.String(10))
    endpoint = db.Column(db.String(200))
    parameters = db.Column(db.Text)
    status_code = db.Column(db.Integer)
    is_malicious = db.Column(db.Boolean, default=False)
    response_time = db.Column(db.Float)

    def __repr__(self):
        return f'<RequestLog {self.method} {self.endpoint}>'
