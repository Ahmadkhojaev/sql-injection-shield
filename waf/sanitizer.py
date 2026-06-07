"""
Input Sanitization (Tozalash) Moduli
Foydalanuvchi kiritgan ma'lumotlarni xavfsiz qilish.
"""

import re
import html


class InputSanitizer:
    """Kiritilgan ma'lumotlarni tozalash va xavfsizlashtirish"""

    SQL_SPECIAL_CHARS = ["'", '"', ';', '--', '/*', '*/', '\\', '\x00']

    ALLOWED_USERNAME_CHARS = re.compile(r'^[a-zA-Z0-9_.-]+$')
    ALLOWED_SEARCH_CHARS = re.compile(r'^[a-zA-Z0-9\s.,!?()-]+$')

    @staticmethod
    def escape_sql_chars(input_string):
        """SQL maxsus belgilarini escape qilish"""
        if not input_string:
            return input_string
        result = input_string
        result = result.replace("'", "''")
        result = result.replace("\\", "\\\\")
        result = result.replace("\x00", "")
        return result

    @staticmethod
    def sanitize_username(username):
        """Username ni tozalash"""
        if not username:
            return None
        username = username.strip()
        if len(username) > 50:
            return None
        if not InputSanitizer.ALLOWED_USERNAME_CHARS.match(username):
            return None
        return username

    @staticmethod
    def sanitize_search_query(query):
        """Qidiruv so'rovini tozalash"""
        if not query:
            return ""
        query = html.escape(query)
        if len(query) > 100:
            query = query[:100]

        sql_keywords = [
            'UNION', 'SELECT', 'INSERT', 'UPDATE', 'DELETE',
            'DROP', 'CREATE', 'ALTER', 'EXEC', 'EXECUTE',
            'INFORMATION_SCHEMA', 'SLEEP', 'BENCHMARK',
            'WAITFOR', 'xp_cmdshell'
        ]

        for keyword in sql_keywords:
            pattern = re.compile(re.escape(keyword), re.IGNORECASE)
            query = pattern.sub('', query)

        return query.strip()

    @staticmethod
    def sanitize_integer(value):
        """Integer qiymatni tekshirish"""
        try:
            return int(value)
        except (ValueError, TypeError):
            return None

    @staticmethod
    def sanitize_email(email):
        """Email ni tekshirish"""
        if not email:
            return None
        email = email.strip().lower()
        email_pattern = re.compile(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$')
        if not email_pattern.match(email):
            return None
        if len(email) > 120:
            return None
        return email

    @staticmethod
    def detect_encoding_attack(input_string):
        """Kodlash hujumlarini aniqlash"""
        if not input_string:
            return False
        url_encoded_patterns = ['%27', '%22', '%3B', '%2D%2D', '%23', '%2F%2A']
        double_encoded = ['%2527', '%2522']
        input_lower = input_string.lower()
        for pattern in url_encoded_patterns + double_encoded:
            if pattern.lower() in input_lower:
                return True
        return False
