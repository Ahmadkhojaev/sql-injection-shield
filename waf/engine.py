"""
WAF (Web Application Firewall) Engine
SQL Injection hujumlarini aniqlash va bloklash tizimi.

Qo'llaniladigan usullar:
1. Signature-based detection (pattern matching)
2. Heuristic analysis (evristik tahlil)
3. Blacklist/Whitelist
4. Input length validation
5. Encoding detection
"""

import re
import logging
from datetime import datetime

logger = logging.getLogger('waf_engine')


class WAFEngine:
    """
    SQL Injection Detection Engine
    Turli xil SQL injection turlarini aniqlaydi:
    - Classic SQL Injection
    - Union-based Injection
    - Boolean-based Blind Injection
    - Time-based Blind Injection
    - Error-based Injection
    - Stacked Queries
    - Comment-based Injection
    """

    def __init__(self):
        self.detection_rules = self._load_rules()
        self.whitelist = set()
        self.stats = {
            'total_checks': 0,
            'attacks_detected': 0,
            'false_positives': 0
        }

    def _load_rules(self):
        """SQL Injection aniqlash qoidalarini yuklash"""
        rules = [
            # ==========================================
            # 1. CLASSIC SQL INJECTION
            # ==========================================
            {
                'id': 'SQLI-001',
                'name': 'Classic OR-based Injection',
                'type': 'Classic SQL Injection',
                'pattern': r"(\b(OR|AND)\b\s+[\'\"]?\d+[\'\"]?\s*=\s*[\'\"]?\d+[\'\"]?)",
                'severity': 'high',
                'description': "OR/AND sharti bilan teng qiymat kiritish (masalan: OR 1=1)"
            },
            {
                'id': 'SQLI-002',
                'name': 'Always True Condition',
                'type': 'Classic SQL Injection',
                'pattern': r"(\b(OR|AND)\b\s+[\'\"]?[a-zA-Z]+[\'\"]?\s*=\s*[\'\"]?[a-zA-Z]+[\'\"]?)",
                'severity': 'high',
                'description': "Har doim true bo'ladigan shart (masalan: OR 'a'='a')"
            },
            {
                'id': 'SQLI-003',
                'name': 'Single Quote Injection',
                'pattern': r"([\'\"];\s*--)",
                'type': 'Classic SQL Injection',
                'severity': 'medium',
                'description': "Qo'shtirnoq va izoh yordamida SQL buzish"
            },

            # ==========================================
            # 2. UNION-BASED INJECTION
            # ==========================================
            {
                'id': 'SQLI-010',
                'name': 'UNION SELECT Attack',
                'type': 'Union-based Injection',
                'pattern': r"(\bUNION\b\s+(ALL\s+)?SELECT\b)",
                'severity': 'critical',
                'description': "UNION SELECT orqali boshqa jadvallardan ma'lumot olish"
            },
            {
                'id': 'SQLI-011',
                'name': 'UNION with Information Schema',
                'type': 'Union-based Injection',
                'pattern': r"(\bUNION\b.*\bINFORMATION_SCHEMA\b)",
                'severity': 'critical',
                'description': "UNION orqali ma'lumotlar bazasi tuzilmasini olish"
            },

            # ==========================================
            # 3. BOOLEAN-BASED BLIND INJECTION
            # ==========================================
            {
                'id': 'SQLI-020',
                'name': 'Boolean Blind - Substring',
                'type': 'Boolean-based Blind Injection',
                'pattern': r"(\b(SUBSTRING|SUBSTR|MID)\s*\()",
                'severity': 'high',
                'description': "SUBSTRING funksiyasi orqali belgi bo'yicha ma'lumot olish"
            },
            {
                'id': 'SQLI-021',
                'name': 'Boolean Blind - ASCII/ORD',
                'type': 'Boolean-based Blind Injection',
                'pattern': r"(\b(ASCII|ORD|CHAR)\s*\()",
                'severity': 'medium',
                'description': "ASCII/ORD funksiyalari orqali belgilarni aniqlash"
            },
            {
                'id': 'SQLI-022',
                'name': 'Boolean Blind - IF/CASE',
                'type': 'Boolean-based Blind Injection',
                'pattern': r"(\bIF\s*\(.*,.*,.*\)|\bCASE\s+WHEN\b)",
                'severity': 'high',
                'description': "IF/CASE shart operatorlari orqali ma'lumot olish"
            },

            # ==========================================
            # 4. TIME-BASED BLIND INJECTION
            # ==========================================
            {
                'id': 'SQLI-030',
                'name': 'Time-based - SLEEP/WAITFOR',
                'type': 'Time-based Blind Injection',
                'pattern': r"(\b(SLEEP|WAITFOR\s+DELAY|BENCHMARK)\s*\()",
                'severity': 'critical',
                'description': "SLEEP/WAITFOR orqali vaqt asosida ma'lumot olish"
            },
            {
                'id': 'SQLI-031',
                'name': 'Time-based - pg_sleep',
                'type': 'Time-based Blind Injection',
                'pattern': r"(\bpg_sleep\s*\()",
                'severity': 'critical',
                'description': "PostgreSQL pg_sleep funksiyasi orqali hujum"
            },

            # ==========================================
            # 5. ERROR-BASED INJECTION
            # ==========================================
            {
                'id': 'SQLI-040',
                'name': 'Error-based - EXTRACTVALUE/UPDATEXML',
                'type': 'Error-based Injection',
                'pattern': r"(\b(EXTRACTVALUE|UPDATEXML|XMLTYPE)\s*\()",
                'severity': 'high',
                'description': "XML funksiyalari orqali xatolik chiqarish"
            },
            {
                'id': 'SQLI-041',
                'name': 'Error-based - CONVERT/CAST',
                'type': 'Error-based Injection',
                'pattern': r"(\b(CONVERT|CAST)\s*\(.*\b(INT|CHAR|VARCHAR)\b)",
                'severity': 'medium',
                'description': "Tip o'zgartirish orqali xatolik chiqarish"
            },

            # ==========================================
            # 6. STACKED QUERIES
            # ==========================================
            {
                'id': 'SQLI-050',
                'name': 'Stacked Query - DROP',
                'type': 'Stacked Queries',
                'pattern': r"(;\s*DROP\s+(TABLE|DATABASE)\b)",
                'severity': 'critical',
                'description': "Qo'shimcha so'rov orqali jadval/bazani o'chirish"
            },
            {
                'id': 'SQLI-051',
                'name': 'Stacked Query - INSERT/UPDATE/DELETE',
                'type': 'Stacked Queries',
                'pattern': r"(;\s*(INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b)",
                'severity': 'critical',
                'description': "Qo'shimcha so'rov orqali ma'lumotlarni o'zgartirish"
            },
            {
                'id': 'SQLI-052',
                'name': 'Stacked Query - CREATE/ALTER',
                'type': 'Stacked Queries',
                'pattern': r"(;\s*(CREATE|ALTER)\s+(TABLE|DATABASE|USER)\b)",
                'severity': 'critical',
                'description': "Qo'shimcha so'rov orqali struktura o'zgartirish"
            },

            # ==========================================
            # 7. COMMENT-BASED INJECTION
            # ==========================================
            {
                'id': 'SQLI-060',
                'name': 'SQL Comment Injection',
                'type': 'Comment-based Injection',
                'pattern': r"(--\s*$|/\*.*\*/|#\s*$)",
                'severity': 'medium',
                'description': "SQL izohlar orqali so'rov qolgan qismini o'chirish"
            },
            {
                'id': 'SQLI-061',
                'name': 'Inline Comment Bypass',
                'type': 'Comment-based Injection',
                'pattern': r"(/\*!.*\*/)",
                'severity': 'high',
                'description': "MySQL inline izoh orqali filtrni chetlab o'tish"
            },

            # ==========================================
            # 8. ADVANCED TECHNIQUES
            # ==========================================
            {
                'id': 'SQLI-070',
                'name': 'Hex Encoding Attack',
                'type': 'Encoding-based Injection',
                'pattern': r"(0x[0-9a-fA-F]+)",
                'severity': 'medium',
                'description': "Hex kodlash orqali filtrni chetlab o'tish"
            },
            {
                'id': 'SQLI-071',
                'name': 'CHAR() Function Bypass',
                'type': 'Encoding-based Injection',
                'pattern': r"(\bCHAR\s*\(\s*\d+(\s*,\s*\d+)*\s*\))",
                'severity': 'medium',
                'description': "CHAR() funksiyasi orqali belgilarni yashirish"
            },
            {
                'id': 'SQLI-080',
                'name': 'System Command Execution',
                'type': 'OS Command Injection',
                'pattern': r"(\b(xp_cmdshell|EXEC\s+master|INTO\s+OUTFILE|LOAD_FILE)\b)",
                'severity': 'critical',
                'description': "Tizim buyruqlarini bajarish hujumi"
            },
            {
                'id': 'SQLI-081',
                'name': 'Database Enumeration',
                'type': 'Information Gathering',
                'pattern': r"(\b(@@version|version\(\)|database\(\)|user\(\)|current_user)\b)",
                'severity': 'high',
                'description': "Ma'lumotlar bazasi versiyasi va tafsilotlarini olish"
            },

            # ==========================================
            # 9. COMMON PAYLOADS
            # ==========================================
            {
                'id': 'SQLI-090',
                'name': 'Admin Bypass Attempt',
                'type': 'Authentication Bypass',
                'pattern': r"(admin[\'\"]?\s*--)",
                'severity': 'high',
                'description': "Admin login ni chetlab o'tish urinishi"
            },
            {
                'id': 'SQLI-091',
                'name': 'Quote-based Escape',
                'type': 'Classic SQL Injection',
                'pattern': r"([\'\"](\s*)(OR|AND|UNION|SELECT|INSERT|UPDATE|DELETE|DROP|EXEC)(\s+))",
                'severity': 'high',
                'description': "Qo'shtirnoq bilan SQL kalit so'zlarini kiritish"
            },
        ]

        return rules

    def detect(self, input_string):
        """
        Kiritilgan matnni SQL Injection hujumlari uchun tekshirish.

        Args:
            input_string: Tekshiriladigan matn

        Returns:
            tuple: (is_attack: bool, attack_info: dict or None)
        """
        self.stats['total_checks'] += 1

        if not input_string or not isinstance(input_string, str):
            return False, None

        # Whitelist tekshiruvi
        if input_string in self.whitelist:
            return False, None

        # Uzunlik tekshiruvi (juda uzun kiritish - shubhali)
        if len(input_string) > 500:
            self.stats['attacks_detected'] += 1
            return True, {
                'rule_id': 'SQLI-LENGTH',
                'type': 'Suspicious Input Length',
                'severity': 'medium',
                'description': f'Kiritilgan matn juda uzun ({len(input_string)} belgi)',
                'matched_pattern': input_string[:100] + '...'
            }

        # Barcha qoidalar bo'yicha tekshirish
        for rule in self.detection_rules:
            try:
                match = re.search(rule['pattern'], input_string, re.IGNORECASE)
                if match:
                    self.stats['attacks_detected'] += 1
                    logger.warning(
                        f"SQL Injection aniqlandi! Rule: {rule['id']} | "
                        f"Type: {rule['type']} | Input: {input_string[:100]}"
                    )
                    return True, {
                        'rule_id': rule['id'],
                        'type': rule['type'],
                        'name': rule['name'],
                        'severity': rule['severity'],
                        'description': rule['description'],
                        'matched_pattern': match.group(0)
                    }
            except re.error:
                continue

        return False, None

    def detect_multiple(self, params_dict):
        """
        Bir nechta parametrlarni tekshirish.

        Args:
            params_dict: {param_name: param_value} lug'ati

        Returns:
            list: Aniqlangan hujumlar ro'yxati
        """
        attacks = []
        for param_name, param_value in params_dict.items():
            is_attack, attack_info = self.detect(str(param_value))
            if is_attack:
                attack_info['parameter'] = param_name
                attack_info['value'] = param_value
                attacks.append(attack_info)
        return attacks

    def add_to_whitelist(self, value):
        """Qiymatni whitelist ga qo'shish"""
        self.whitelist.add(value)

    def remove_from_whitelist(self, value):
        """Qiymatni whitelist dan o'chirish"""
        self.whitelist.discard(value)

    def get_stats(self):
        """Statistikani olish"""
        return self.stats.copy()

    def get_rules_count(self):
        """Qoidalar sonini olish"""
        return len(self.detection_rules)

    def get_rules_by_type(self):
        """Qoidalarni tur bo'yicha guruhlash"""
        types = {}
        for rule in self.detection_rules:
            rule_type = rule['type']
            if rule_type not in types:
                types[rule_type] = []
            types[rule_type].append(rule)
        return types
