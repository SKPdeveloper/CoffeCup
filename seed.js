const sqlite3 = require('sqlite3').verbose();
const { open } = require('sqlite');
const bcrypt = require('bcrypt');
const path = require('path');

// Роли користувачів
const ROLES = {
    CLIENT: 'client',
    MANAGER: 'manager',
    ADMIN: 'admin'
};

// Шлях до бази даних
const dbPath = path.join(__dirname, 'database.sqlite');

// Функція для хешування паролів
async function hashPassword(password) {
    return await bcrypt.hash(password, 10);
}

// Функція для ініціалізації бази даних і заповнення її даними
async function seedDatabase() {
    console.log('Початок заповнення бази даних...');

    // Відкриття з'єднання з базою даних
    const db = await open({
        filename: dbPath,
        driver: sqlite3.Database
    });

    try {
        // Створення таблиць, якщо вони не існують
        await db.exec(`
      -- Таблиця користувачів
      CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL,
        role TEXT NOT NULL,
        approved INTEGER DEFAULT 1
      );

      -- Таблиця кав'ярень
      CREATE TABLE IF NOT EXISTS coffee_shops (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        address TEXT NOT NULL,
        latitude REAL NOT NULL,
        longitude REAL NOT NULL,
        working_hours TEXT NOT NULL,
        manager_id INTEGER,
        FOREIGN KEY(manager_id) REFERENCES users(id) ON DELETE SET NULL
      );

      -- Таблиця товарів
      CREATE TABLE IF NOT EXISTS products (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        description TEXT,
        price REAL NOT NULL,
        category TEXT NOT NULL,
        image TEXT
      );

      -- Таблиця замовлень
      CREATE TABLE IF NOT EXISTS orders (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        coffee_shop_id INTEGER NOT NULL,
        datetime TEXT NOT NULL,
        status TEXT DEFAULT 'new',
        created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
        FOREIGN KEY(coffee_shop_id) REFERENCES coffee_shops(id) ON DELETE CASCADE
      );

      -- Таблиця позицій замовлення
      CREATE TABLE IF NOT EXISTS order_items (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        order_id INTEGER NOT NULL,
        product_id INTEGER NOT NULL,
        quantity INTEGER NOT NULL,
        FOREIGN KEY(order_id) REFERENCES orders(id) ON DELETE CASCADE,
        FOREIGN KEY(product_id) REFERENCES products(id) ON DELETE RESTRICT
      );
    `);

        // Видалення існуючих даних
        console.log('Видалення існуючих даних...');
        await db.exec(`
      DELETE FROM order_items;
      DELETE FROM orders;
      DELETE FROM products;
      DELETE FROM coffee_shops;
      DELETE FROM users;
      DELETE FROM sqlite_sequence WHERE name IN ('users', 'coffee_shops', 'products', 'orders', 'order_items');
    `);

        // Додавання адміністратора
        console.log('Додавання адміністратора...');
        const adminPassword = await hashPassword('admin123');
        await db.run(
            'INSERT INTO users (username, password, role, approved) VALUES (?, ?, ?, ?)',
            ['admin', adminPassword, ROLES.ADMIN, 1]
        );

        // Додавання клієнтів
        console.log('Додавання клієнтів...');
        const clients = [
            { username: 'client1', password: 'client123' },
            { username: 'client2', password: 'client123' },
            { username: 'client3', password: 'client123' },
            { username: 'client4', password: 'client123' },
            { username: 'client5', password: 'client123' }
        ];

        for (const client of clients) {
            const hashedPassword = await hashPassword(client.password);
            await db.run(
                'INSERT INTO users (username, password, role, approved) VALUES (?, ?, ?, ?)',
                [client.username, hashedPassword, ROLES.CLIENT, 1]
            );
        }

        // Додавання менеджерів
        console.log('Додавання менеджерів...');
        const managers = [
            { username: 'manager1', password: 'manager123' },
            { username: 'manager2', password: 'manager123' },
            { username: 'manager3', password: 'manager123' }
        ];

        for (const manager of managers) {
            const hashedPassword = await hashPassword(manager.password);
            await db.run(
                'INSERT INTO users (username, password, role, approved) VALUES (?, ?, ?, ?)',
                [manager.username, hashedPassword, ROLES.MANAGER, 1]
            );
        }

        // Отримання ID менеджерів
        const managerIds = await db.all('SELECT id FROM users WHERE role = ? ORDER BY id', [ROLES.MANAGER]);

        // Додавання кав'ярень
        console.log('Додавання кав\'ярень...');
        const coffeeShops = [
            {
                name: 'CoffeeCup Центр',
                address: 'вул. Хрещатик, 22, Київ',
                latitude: 50.447,
                longitude: 30.522,
                working_hours: '08:00 - 22:00',
                manager_id: managerIds[0].id
            },
            {
                name: 'CoffeeCup Поділ',
                address: 'вул. Сагайдачного, 15, Київ',
                latitude: 50.464,
                longitude: 30.516,
                working_hours: '09:00 - 21:00',
                manager_id: managerIds[0].id
            },
            {
                name: 'CoffeeCup Оболонь',
                address: 'просп. Оболонський, 24, Київ',
                latitude: 50.504,
                longitude: 30.498,
                working_hours: '08:00 - 20:00',
                manager_id: managerIds[1].id
            },
            {
                name: 'CoffeeCup Либідська',
                address: 'вул. Велика Васильківська, 100, Київ',
                latitude: 50.422,
                longitude: 30.521,
                working_hours: '08:00 - 21:00',
                manager_id: managerIds[1].id
            },
            {
                name: 'CoffeeCup Позняки',
                address: 'просп. Петра Григоренка, 18, Київ',
                latitude: 50.398,
                longitude: 30.634,
                working_hours: '09:00 - 21:00',
                manager_id: managerIds[1].id
            },
            {
                name: 'CoffeeCup Академмістечко',
                address: 'просп. Академіка Палладіна, 16, Київ',
                latitude: 50.454,
                longitude: 30.355,
                working_hours: '08:30 - 20:30',
                manager_id: managerIds[2].id
            },
            {
                name: 'CoffeeCup Львівська площа',
                address: 'вул. Володимирська, 24, Київ',
                latitude: 50.456,
                longitude: 30.511,
                working_hours: '08:00 - 23:00',
                manager_id: managerIds[2].id
            },
            // Нові точки
            {
                name: 'CoffeeCup Ірпінь',
                address: 'вул. Університетська, 2г, Ірпінь',
                latitude: 50.521,
                longitude: 30.250,
                working_hours: '08:00 - 21:00',
                manager_id: managerIds[0].id
            },
            {
                name: 'CoffeeCup Буча',
                address: 'вул. Енергетиків, 1в, Буча',
                latitude: 50.548,
                longitude: 30.221,
                working_hours: '08:30 - 20:30',
                manager_id: managerIds[1].id
            },
            {
                name: 'CoffeeCup Биківня',
                address: 'вул. Кіото, 19, Київ',
                latitude: 50.474,
                longitude: 30.651,
                working_hours: '09:00 - 20:00',
                manager_id: managerIds[2].id
            },
            {
                name: 'CoffeeCup Троєщина',
                address: 'просп. Володимира Маяковського, 75, Київ',
                latitude: 50.516,
                longitude: 30.604,
                working_hours: '08:00 - 21:00',
                manager_id: managerIds[0].id
            }
        ];

        for (const shop of coffeeShops) {
            await db.run(
                'INSERT INTO coffee_shops (name, address, latitude, longitude, working_hours, manager_id) VALUES (?, ?, ?, ?, ?, ?)',
                [shop.name, shop.address, shop.latitude, shop.longitude, shop.working_hours, shop.manager_id]
            );
        }

        // Додавання товарів
        console.log('Додавання товарів...');
        const products = [
            {
                name: 'Еспресо',
                description: 'Класичний італійський еспресо з насиченим смаком та ароматом',
                price: 30,
                category: 'Кава',
                image: 'espresso.jpg'
            },
            {
                name: 'Капучино',
                description: 'Еспресо з молочною пінкою та посипкою з какао',
                price: 45,
                category: 'Кава',
                image: 'cappuccino.jpg'
            },
            {
                name: 'Лате',
                description: 'Ніжний кавовий напій з молоком та невеликою кількістю пінки',
                price: 50,
                category: 'Кава',
                image: 'latte.jpg'
            },
            {
                name: 'Американо',
                description: 'Еспресо з додаванням гарячої води',
                price: 35,
                category: 'Кава',
                image: 'americano.jpg'
            },
            {
                name: 'Флет Вайт',
                description: 'Еспресо з гарячим молоком та мікропінкою',
                price: 55,
                category: 'Кава',
                image: 'flat-white.jpg'
            },
            {
                name: 'Мокачино',
                description: 'Капучино з додаванням шоколаду',
                price: 60,
                category: 'Кава',
                image: 'mocaccino.jpg'
            },
            {
                name: 'Чізкейк',
                description: 'Класичний чізкейк з полуничним соусом',
                price: 65,
                category: 'Десерти',
                image: 'cheesecake.jpg'
            },
            {
                name: 'Тірамісу',
                description: 'Традиційний італійський десерт з кавовим просоченням',
                price: 70,
                category: 'Десерти',
                image: 'tiramisu.jpg'
            },
            {
                name: 'Круасан',
                description: 'Свіжоспечений французький круасан з маслом',
                price: 40,
                category: 'Десерти',
                image: 'croissant.jpg'
            },
            {
                name: 'Шоколадний маффін',
                description: 'Вологий шоколадний маффін з шоколадними чіпсами',
                price: 45,
                category: 'Десерти',
                image: 'chocolate-muffin.jpg'
            }
        ];

        for (const product of products) {
            await db.run(
                'INSERT INTO products (name, description, price, category, image) VALUES (?, ?, ?, ?, ?)',
                [product.name, product.description, product.price, product.category, product.image]
            );
        }

        // Додавання кілька замовлень
        console.log('Додавання замовлень...');
        const clientIds = await db.all('SELECT id FROM users WHERE role = ? ORDER BY id', [ROLES.CLIENT]);
        const coffeeShopIds = await db.all('SELECT id FROM coffee_shops ORDER BY id');
        const productIds = await db.all('SELECT id FROM products ORDER BY id');

        const statuses = ['new', 'confirmed', 'ready', 'completed', 'cancelled'];

        // Створення 10 замовлень
        for (let i = 0; i < 10; i++) {
            const clientId = clientIds[Math.floor(Math.random() * clientIds.length)].id;
            const coffeeShopId = coffeeShopIds[Math.floor(Math.random() * coffeeShopIds.length)].id;

            // Генерація випадкової дати за останні 7 днів
            const date = new Date();
            date.setDate(date.getDate() - Math.floor(Math.random() * 7));
            date.setHours(8 + Math.floor(Math.random() * 12), Math.floor(Math.random() * 60));

            const status = statuses[Math.floor(Math.random() * statuses.length)];

            const result = await db.run(
                'INSERT INTO orders (user_id, coffee_shop_id, datetime, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)',
                [clientId, coffeeShopId, date.toISOString(), status, date.toISOString(), date.toISOString()]
            );

            const orderId = result.lastID;

            // Додавання 1-3 товарів до замовлення
            const itemCount = Math.floor(Math.random() * 3) + 1;
            const usedProductIds = new Set();

            for (let j = 0; j < itemCount; j++) {
                let productId;
                do {
                    productId = productIds[Math.floor(Math.random() * productIds.length)].id;
                } while (usedProductIds.has(productId));

                usedProductIds.add(productId);

                const quantity = Math.floor(Math.random() * 2) + 1;

                await db.run(
                    'INSERT INTO order_items (order_id, product_id, quantity) VALUES (?, ?, ?)',
                    [orderId, productId, quantity]
                );
            }
        }

        console.log('База даних успішно заповнена!');

    } catch (err) {
        console.error('Помилка заповнення бази даних:', err);
    } finally {
        await db.close();
    }
}

// Запуск сіду
seedDatabase().catch(err => {
    console.error('Помилка виконання сіду:', err);
});