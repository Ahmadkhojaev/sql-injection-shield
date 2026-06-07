"""
WAF Logging & Alert Tizimi
Barcha hujumlarni qayd qilish va ogohlantirish.
"""

import logging
import os
import json
from datetime import datetime
from logging.handlers import RotatingFileHandler

# Logs papkasini yaratish
LOGS_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'logs')
os.makedirs(LOGS_DIR, exist_ok=True)


class WAFLogger:
    """WAF uchun maxsus logger"""

    def __init__(self):
        self.attack_logger = self._setup_attack_logger()
        self.access_logger = self._setup_access_logger()
        self.alert_logger = self._setup_alert_logger()

    def _setup_attack_logger(self):
        """Hujumlar uchun logger"""
        logger = logging.getLogger('waf.attacks')
        logger.setLevel(logging.WARNING)

        handler = RotatingFileHandler(
            os.path.join(LOGS_DIR, 'attacks.log'),
            maxBytes=5 * 1024 * 1024,
            backupCount=10
        )
        handler.setLevel(logging.WARNING)

        formatter = logging.Formatter(
            '[%(asctime)s] [%(levelname)s] %(message)s',
            datefmt='%Y-%m-%d %H:%M:%S'
        )
        handler.setFormatter(formatter)

        if not logger.handlers:
            logger.addHandler(handler)

        return logger

    def _setup_access_logger(self):
        """Barcha so'rovlar uchun logger"""
        logger = logging.getLogger('waf.access')
        logger.setLevel(logging.INFO)

        handler = RotatingFileHandler(
            os.path.join(LOGS_DIR, 'access.log'),
            maxBytes=10 * 1024 * 1024,
            backupCount=5
        )
        handler.setLevel(logging.INFO)

        formatter = logging.Formatter(
            '[%(asctime)s] %(message)s',
            datefmt='%Y-%m-%d %H:%M:%S'
        )
        handler.setFormatter(formatter)

        if not logger.handlers:
            logger.addHandler(handler)

        return logger

    def _setup_alert_logger(self):
        """Kritik ogohlantirishlar uchun logger"""
        logger = logging.getLogger('waf.alerts')
        logger.setLevel(logging.CRITICAL)

        handler = RotatingFileHandler(
            os.path.join(LOGS_DIR, 'alerts.log'),
            maxBytes=2 * 1024 * 1024,
            backupCount=5
        )
        handler.setLevel(logging.CRITICAL)

        formatter = logging.Formatter(
            '[%(asctime)s] [ALERT] %(message)s',
            datefmt='%Y-%m-%d %H:%M:%S'
        )
        handler.setFormatter(formatter)

        if not logger.handlers:
            logger.addHandler(handler)

        return logger

    def log_attack(self, ip_address, attack_type, payload, endpoint, severity, blocked=True):
        """Hujumni qayd qilish"""
        log_entry = {
            'timestamp': datetime.utcnow().isoformat(),
            'ip_address': ip_address,
            'attack_type': attack_type,
            'payload': payload[:500],
            'endpoint': endpoint,
            'severity': severity,
            'blocked': blocked
        }

        message = (
            f"IP: {ip_address} | "
            f"Type: {attack_type} | "
            f"Severity: {severity.upper()} | "
            f"Endpoint: {endpoint} | "
            f"Blocked: {blocked} | "
            f"Payload: {payload[:100]}"
        )

        self.attack_logger.warning(message)

        if severity in ('critical', 'high'):
            self.trigger_alert(log_entry)

        self._write_json_log(log_entry)

        return log_entry

    def log_access(self, ip_address, method, endpoint, status_code, response_time=None):
        """So'rovni qayd qilish"""
        message = (
            f"{ip_address} | {method} {endpoint} | "
            f"Status: {status_code} | "
            f"Time: {response_time:.3f}s" if response_time else
            f"{ip_address} | {method} {endpoint} | Status: {status_code}"
        )
        self.access_logger.info(message)

    def trigger_alert(self, attack_info):
        """Kritik hujumda ogohlantirish"""
        alert_message = (
            f"CRITICAL ALERT! | "
            f"IP: {attack_info['ip_address']} | "
            f"Attack: {attack_info['attack_type']} | "
            f"Severity: {attack_info['severity']} | "
            f"Endpoint: {attack_info['endpoint']}"
        )

        self.alert_logger.critical(alert_message)

        print(f"\n{'='*60}")
        print(f"XAVFSIZLIK OGOHLANTIRISHИ!")
        print(f"{'='*60}")
        print(f"  Vaqt:      {attack_info['timestamp']}")
        print(f"  IP:        {attack_info['ip_address']}")
        print(f"  Hujum:     {attack_info['attack_type']}")
        print(f"  Daraja:    {attack_info['severity'].upper()}")
        print(f"  Endpoint:  {attack_info['endpoint']}")
        print(f"  Payload:   {attack_info['payload'][:80]}")
        print(f"  Bloklandi: {'Ha' if attack_info['blocked'] else 'YO`Q!'}")
        print(f"{'='*60}\n")

        return alert_message

    def _write_json_log(self, log_entry):
        """JSON formatda log yozish"""
        json_log_file = os.path.join(LOGS_DIR, 'attacks.json')

        try:
            if os.path.exists(json_log_file):
                with open(json_log_file, 'r') as f:
                    try:
                        logs = json.load(f)
                    except json.JSONDecodeError:
                        logs = []
            else:
                logs = []

            logs.append(log_entry)

            if len(logs) > 1000:
                logs = logs[-1000:]

            with open(json_log_file, 'w') as f:
                json.dump(logs, f, indent=2, ensure_ascii=False)

        except Exception as e:
            self.attack_logger.error(f"JSON log yozishda xatolik: {e}")

    def get_attack_summary(self):
        """Hujumlar xulosasini olish"""
        json_log_file = os.path.join(LOGS_DIR, 'attacks.json')

        if not os.path.exists(json_log_file):
            return {'total': 0, 'by_type': {}, 'by_severity': {}, 'by_ip': {}}

        try:
            with open(json_log_file, 'r') as f:
                logs = json.load(f)

            summary = {
                'total': len(logs),
                'by_type': {},
                'by_severity': {},
                'by_ip': {},
                'blocked': sum(1 for l in logs if l.get('blocked', False)),
                'not_blocked': sum(1 for l in logs if not l.get('blocked', False))
            }

            for log in logs:
                attack_type = log.get('attack_type', 'unknown')
                summary['by_type'][attack_type] = summary['by_type'].get(attack_type, 0) + 1

                severity = log.get('severity', 'unknown')
                summary['by_severity'][severity] = summary['by_severity'].get(severity, 0) + 1

                ip = log.get('ip_address', 'unknown')
                summary['by_ip'][ip] = summary['by_ip'].get(ip, 0) + 1

            return summary

        except Exception:
            return {'total': 0, 'by_type': {}, 'by_severity': {}, 'by_ip': {}}
