"""
SQL Injection Hujum Simulyatsiyasi va Test Skripti
Ishga tushirish: python tests/test_attacks.py
"""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from colorama import Fore, Style, init
from waf.engine import WAFEngine
from waf.logger import WAFLogger

init(autoreset=True)

waf = WAFEngine()
logger = WAFLogger()

ATTACK_PAYLOADS = {
    "Classic SQL Injection": [
        "' OR '1'='1' --",
        "' OR '1'='1'/*",
        "' OR 1=1 --",
        "admin' --",
        "' OR 'x'='x",
        "1' OR '1'='1",
        "' OR ''='",
        "'; --",
        "' AND 1=1 --",
        "' OR 'a'='a",
    ],
    "Union-based Injection": [
        "' UNION SELECT NULL, username, password FROM users --",
        "' UNION ALL SELECT 1,2,3,4,5 --",
        "' UNION SELECT * FROM information_schema.tables --",
        "1 UNION SELECT username,password FROM users",
        "' UNION SELECT NULL,table_name FROM INFORMATION_SCHEMA.TABLES --",
        "' UNION SELECT column_name FROM information_schema.columns --",
    ],
    "Boolean-based Blind Injection": [
        "' AND SUBSTRING(username,1,1)='a' --",
        "' AND ASCII(SUBSTR(database(),1,1))>64 --",
        "' AND (SELECT COUNT(*) FROM users)>0 --",
        "1 AND IF(1=1,'a','b')='a'",
        "' AND ORD(MID(version(),1,1))>51 --",
        "' AND CASE WHEN (1=1) THEN 1 ELSE 0 END --",
    ],
    "Time-based Blind Injection": [
        "'; WAITFOR DELAY '0:0:5' --",
        "' AND SLEEP(5) --",
        "1; SELECT BENCHMARK(10000000,SHA1('test'))",
        "'; SELECT pg_sleep(5) --",
        "' AND (SELECT SLEEP(5) FROM dual WHERE 1=1) --",
    ],
    "Error-based Injection": [
        "' AND EXTRACTVALUE(1, CONCAT(0x7e, version())) --",
        "' AND UPDATEXML(1, CONCAT(0x7e, version()), 1) --",
        "' AND CAST(version() AS INT) --",
        "' AND CONVERT(INT, @@version) --",
    ],
    "Stacked Queries": [
        "'; DROP TABLE users --",
        "'; INSERT INTO users VALUES('hacker','hacked','h@ck.com','admin') --",
        "'; UPDATE users SET role='admin' WHERE username='hacker' --",
        "'; DELETE FROM users WHERE 1=1 --",
        "'; CREATE TABLE hacked(data TEXT) --",
        "'; ALTER TABLE users ADD COLUMN backdoor TEXT --",
    ],
    "Comment-based Injection": [
        "admin'/*",
        "' OR 1=1 #",
        "' OR 1=1 --",
        "/*!50000SELECT*/ * FROM users",
        "admin'-- ",
    ],
    "Encoding-based Injection": [
        "0x27204f5220273127273d2731",
        "CHAR(39,32,79,82,32,39,49,39,61,39,49)",
        "admin%27%20--",
        "%2527%2520OR%25201%253D1",
    ],
    "OS Command Injection": [
        "'; EXEC xp_cmdshell('whoami') --",
        "' INTO OUTFILE '/tmp/hacked.txt' --",
        "' AND LOAD_FILE('/etc/passwd') --",
        "'; EXEC master..xp_cmdshell 'net user' --",
    ],
    "Information Gathering": [
        "' AND @@version --",
        "' UNION SELECT version(),user(),database() --",
        "' AND current_user() --",
    ],
}

SAFE_INPUTS = [
    "hello", "John Smith", "laptop computer", "john@example.com",
    "Toshkent shahri", "product_name_123", "O'zbekiston",
    "Ma'lumotlar bazasi", "100.50", "2024-01-15",
    "The book's title", "It's a beautiful day", "5 star review", "iPhone 15 Pro Max",
]


def print_header(text):
    print(f"\n{'='*70}")
    print(f"  {text}")
    print(f"{'='*70}")


def print_section(text):
    print(f"\n{Fore.CYAN}{'─'*50}")
    print(f"  {text}")
    print(f"{'─'*50}{Style.RESET_ALL}")


def test_waf_detection():
    print_header("SQL INJECTION DETECTION TEST")
    print(f"  WAF qoidalari soni: {waf.get_rules_count()}")

    total_attacks = 0
    detected_attacks = 0
    missed_attacks = 0
    results_by_type = {}

    for attack_type, payloads in ATTACK_PAYLOADS.items():
        print_section(f"{attack_type} ({len(payloads)} ta payload)")
        type_detected = 0
        type_total = len(payloads)

        for payload in payloads:
            total_attacks += 1
            is_attack, attack_info = waf.detect(payload)

            if is_attack:
                detected_attacks += 1
                type_detected += 1
                severity = attack_info['severity']
                print(f"  {Fore.GREEN}✓ ANIQLANDI{Style.RESET_ALL} | "
                      f"[{severity.upper()}] | Rule: {attack_info['rule_id']} | "
                      f"Payload: {Fore.RED}{payload[:50]}{Style.RESET_ALL}")

                logger.log_attack(
                    ip_address="192.168.1.100",
                    attack_type=attack_info['type'],
                    payload=payload,
                    endpoint="/test",
                    severity=severity,
                    blocked=True
                )
            else:
                missed_attacks += 1
                print(f"  {Fore.RED}✗ O'TKAZILDI{Style.RESET_ALL} | "
                      f"Payload: {Fore.YELLOW}{payload[:50]}{Style.RESET_ALL}")

        rate = (type_detected / type_total * 100) if type_total > 0 else 0
        results_by_type[attack_type] = {'detected': type_detected, 'total': type_total, 'rate': rate}

        color = Fore.GREEN if rate >= 80 else Fore.YELLOW if rate >= 50 else Fore.RED
        print(f"\n  {color}Natija: {type_detected}/{type_total} ({rate:.0f}%){Style.RESET_ALL}")

    return total_attacks, detected_attacks, missed_attacks, results_by_type


def test_false_positives():
    print_section("False Positive Tekshiruvi")

    false_positives = 0
    total_safe = len(SAFE_INPUTS)

    for safe_input in SAFE_INPUTS:
        is_attack, attack_info = waf.detect(safe_input)

        if is_attack:
            false_positives += 1
            print(f"  {Fore.RED}FALSE POSITIVE{Style.RESET_ALL} | '{safe_input}'")
        else:
            print(f"  {Fore.GREEN}✓ TO'G'RI{Style.RESET_ALL} | '{safe_input}' - Xavfsiz")

    fp_rate = (false_positives / total_safe * 100) if total_safe > 0 else 0
    print(f"\n  False Positive Rate: {false_positives}/{total_safe} ({fp_rate:.1f}%)")

    return false_positives, total_safe


def print_final_report(total, detected, missed, results_by_type, fp_count, fp_total):
    detection_rate = (detected / total * 100) if total > 0 else 0
    fp_rate = (fp_count / fp_total * 100) if fp_total > 0 else 0

    print_header("YAKUNIY HISOBOT")

    print(f"""
  Jami hujum payload'lar:      {total}
  Aniqlangan hujumlar:         {detected}
  O'tkazib yuborilgan:         {missed}
  Aniqlash darajasi:           {detection_rate:.1f}%

  Xavfsiz kiritishlar testi:   {fp_total}
  False Positive:              {fp_count}
  False Positive Rate:         {fp_rate:.1f}%
    """)

    print(f"\n  {'Hujum Turi':<35} {'Aniqlangan':<12} {'Daraja'}")
    print(f"  {'─'*60}")

    for attack_type, result in results_by_type.items():
        rate = result['rate']
        color = Fore.GREEN if rate >= 80 else Fore.YELLOW if rate >= 50 else Fore.RED
        bar = '█' * int(rate / 5) + '░' * (20 - int(rate / 5))
        print(f"  {attack_type:<35} {result['detected']}/{result['total']:<8} "
              f"{color}{bar} {rate:.0f}%{Style.RESET_ALL}")

    if detection_rate >= 90:
        grade = f"{Fore.GREEN}A+ (A'lo){Style.RESET_ALL}"
    elif detection_rate >= 80:
        grade = f"{Fore.GREEN}A (Yaxshi){Style.RESET_ALL}"
    elif detection_rate >= 70:
        grade = f"{Fore.YELLOW}B (Qoniqarli){Style.RESET_ALL}"
    else:
        grade = f"{Fore.RED}D (Yomon){Style.RESET_ALL}"

    print(f"\n  WAF BAHOSI: {grade}")
    print(f"  Aniqlash samaradorligi: {detection_rate:.1f}%")
    print(f"  False Positive darajasi: {fp_rate:.1f}%")


if __name__ == '__main__':
    print(f"\n{Fore.CYAN}")
    print("  ╔══════════════════════════════════════════════════════╗")
    print("  ║   SQL INJECTION SHIELD - HUJUM SIMULYATSIYASI       ║")
    print("  ║   Ma'lumotlar Bazasini Hujumlardan Himoyalash        ║")
    print("  ╚══════════════════════════════════════════════════════╝")
    print(f"{Style.RESET_ALL}")

    total, detected, missed, results = test_waf_detection()
    fp_count, fp_total = test_false_positives()
    print_final_report(total, detected, missed, results, fp_count, fp_total)

    print(f"\n  WAF Statistikasi: {waf.get_stats()}")
    print(f"  Log fayllari: ./logs/ papkasida\n")
