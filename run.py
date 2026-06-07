"""
SQL Injection Shield - Asosiy ishga tushirish fayli

Ishga tushirish:
    python run.py

Keyin brauzerni oching:
    http://127.0.0.1:5000
"""

from app import create_app
from models.database import db, User, Product
from flask import redirect


app = create_app()


def seed_database():
    """Test ma'lumotlarini bazaga kiritish"""
    with app.app_context():
        # Agar ma'lumotlar mavjud bo'lsa, qaytadan kiritmaydi
        if User.query.first():
            return

        # Test foydalanuvchilar
        users = [
            User(username='admin', password='admin123', email='admin@example.com', role='admin'),
            User(username='user1', password='password1', email='user1@example.com', role='user'),
            User(username='manager', password='manager456', email='manager@example.com', role='manager'),
            User(username='test', password='test123', email='test@example.com', role='user'),
            User(username='developer', password='dev789', email='dev@example.com', role='developer'),
        ]

        # Test mahsulotlar
        products = [
            Product(name='Laptop HP ProBook', description='Biznes uchun noutbuk', price=899.99, category='Kompyuter'),
            Product(name='Samsung Galaxy S24', description='Flagman smartfon', price=1199.00, category='Telefon'),
            Product(name='Apple MacBook Pro', description='Professional noutbuk', price=2499.00, category='Kompyuter'),
            Product(name='Dell Monitor 27"', description='4K IPS monitor', price=449.99, category='Monitor'),
            Product(name='Logitech MX Master', description='Simsiz sichqoncha', price=99.99, category='Aksessuar'),
            Product(name='Kingston SSD 1TB', description='NVMe SSD disk', price=89.99, category='Xotira'),
            Product(name='Corsair RAM 16GB', description='DDR5 operativ xotira', price=74.99, category='Xotira'),
            Product(name='ASUS ROG Strix', description='O\'yin noutbuki', price=1799.00, category='Kompyuter'),
            Product(name='Sony WH-1000XM5', description='Shovqin bekor qiluvchi quloqlik', price=349.99, category='Audio'),
            Product(name='Anker PowerBank', description='20000mAh tashqi batareya', price=49.99, category='Aksessuar'),
        ]

        db.session.add_all(users)
        db.session.add_all(products)
        db.session.commit()
        print("✅ Test ma'lumotlari bazaga kiritildi!")


# Bosh sahifa marshuti
@app.route('/')
def index():
    from flask import render_template
    return render_template('index.html')


if __name__ == '__main__':
    seed_database()
    print("\n" + "="*50)
    print("  🛡️  SQL Injection Shield")
    print("  Ma'lumotlar Bazasini Hujumlardan Himoyalash")
    print("="*50)
    print(f"\n  🌐 Server: http://127.0.0.1:5000")
    print(f"  📊 Dashboard: http://127.0.0.1:5000/dashboard/")
    print(f"  🔓 Zaif tizim: http://127.0.0.1:5000/vulnerable/")
    print(f"  🛡️  Himoyalangan: http://127.0.0.1:5000/secure/")
    print(f"\n  Test: python tests/test_attacks.py")
    print("="*50 + "\n")

    app.run(debug=True, host='0.0.0.0', port=5000)
