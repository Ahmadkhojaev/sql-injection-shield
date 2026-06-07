import os

basedir = os.path.abspath(os.path.dirname(__file__))


class Config:
    SECRET_KEY = os.environ.get('SECRET_KEY') or 'diplom-ishi-secret-key-2024'
    SQLALCHEMY_DATABASE_URI = os.environ.get('DATABASE_URL') or \
        'sqlite:///' + os.path.join(basedir, 'database.db')
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    WAF_ENABLED = True
    WAF_LOG_FILE = os.path.join(basedir, 'logs', 'waf.log')
    ATTACK_LOG_FILE = os.path.join(basedir, 'logs', 'attacks.log')
    MAX_LOGIN_ATTEMPTS = 5
    BLOCK_DURATION = 300  # 5 daqiqa (sekundlarda)
