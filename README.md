# SQL Injection Shield

## Ma'lumotlar Bazasini Hujumlardan Himoyalash Tizimi

**Diplom Ishi** | SQL Injection Detection & Prevention System

---

## Loyiha Haqida

Bu loyiha ma'lumotlar bazasini SQL Injection hujumlaridan himoyalash uchun mo'ljallangan to'liq tizimdir.

### Asosiy Imkoniyatlar:
- **WAF Engine** - 23 ta aniqlash qoidasi bilan SQL Injection hujumlarini bloklash
- **Zaif Tizim** - Hujumga ochiq demo (taqqoslash uchun)
- **Himoyalangan Tizim** - WAF + ORM + Validation bilan himoyalangan
- **Monitoring Dashboard** - Real-time statistika va grafiklar
- **Alert System** - Kritik hujumlarda ogohlantirish
- **IP Blocking** - Avtomatik IP bloklash

### Test Natijalari:
- **96.2%** hujumlarni aniqlash darajasi
- **0%** false positive
- **WAF bahosi: A+**

---

## O'rnatish

```bash
# 1. Loyihani klonlash
git clone https://github.com/Ahmadkhojaev/sql-injection-shield.git
cd sql-injection-shield

# 2. Kutubxonalarni o'rnatish
pip install -r requirements.txt

# 3. Serverni ishga tushirish
python run.py

# 4. Brauzerni ochish
# http://127.0.0.1:5000
```

## Testlarni Ishga Tushirish

```bash
# WAF unit test (53 ta hujum payload)
python tests/test_attacks.py

# Server orqali test (avval run.py ishga tushiring)
python tests/test_server.py
```

---

## Loyiha Strukturasi

```
sql-injection-shield/
├── app/                      # Flask ilovasi
│   ├── routes/
│   │   ├── vulnerable.py    # Zaif marshrut (SQL Injection ga ochiq)
│   │   ├── secure.py        # Himoyalangan marshrut (WAF + ORM)
│   │   └── dashboard.py     # Monitoring API
│   └── templates/            # HTML shablonlar
├── waf/                      # WAF (Web Application Firewall)
│   ├── engine.py             # Detection engine (23 qoida)
│   ├── sanitizer.py          # Input sanitization
│   └── logger.py             # Logging va Alert
├── models/database.py        # SQLAlchemy modellari
├── tests/
│   ├── test_attacks.py       # 53 ta hujum simulyatsiyasi
│   └── test_server.py        # HTTP server test
├── config.py                 # Konfiguratsiya
├── run.py                    # Ishga tushirish
└── requirements.txt          # Kutubxonalar
```

---

## Himoya Mexanizmlari

| # | Usul | Tafsilot |
|---|------|----------|
| 1 | WAF Engine | 23 ta pattern matching qoida |
| 2 | Parameterized Queries | SQLAlchemy ORM |
| 3 | Input Validation | Uzunlik, format tekshiruvi |
| 4 | Input Sanitization | SQL kalit so'zlarini filtrlash |
| 5 | IP Blocking | Avtomatik bloklash |
| 6 | Logging | Barcha hujumlarni qayd qilish |
| 7 | Alert System | Kritik hujumlarda ogohlantirish |

## Aniqlangan Hujum Turlari

| Hujum Turi | Aniqlash | Daraja |
|-----------|---------|--------|
| Classic SQL Injection | 100% | 10/10 |
| Union-based Injection | 100% | 6/6 |
| Boolean-based Blind | 100% | 6/6 |
| Time-based Blind | 100% | 5/5 |
| Error-based Injection | 100% | 4/4 |
| Stacked Queries | 100% | 6/6 |
| Comment-based | 80% | 4/5 |
| Encoding-based | 75% | 3/4 |
| OS Command Injection | 100% | 4/4 |
| Information Gathering | 100% | 3/3 |

---

## Texnologiyalar

- Python 3.12 | Flask 3.0 | SQLAlchemy | SQLite
- Bootstrap 5 | Chart.js | Font Awesome

## Muallif

Diplom Ishi - Ma'lumotlar Bazasini Hujumlardan Himoyalash
