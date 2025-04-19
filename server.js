const express = require('express');
const bodyParser = require('body-parser');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcrypt');
const path = require('path');
const sqlite3 = require('sqlite3').verbose();
const { open } = require('sqlite');

const app = express();
const PORT = process.env.PORT || 3000;

// Підключення middleware
app.use(bodyParser.json());
app.use(express.static(path.join(__dirname, 'public')));

// Секретний ключ для JWT
const JWT_SECRET = 'coffeecup_secret_key';

// Ролі користувачів
const ROLES = {
    GUEST: 'guest',
    CLIENT: 'client',
    MANAGER: 'manager',
    ADMIN: 'admin'
};

// Ініціалізація бази даних
let db;

async function initDatabase() {
    // Відкриття з'єднання з базою даних
    db = await open({
        filename: './database.sqlite',
        driver: sqlite3.Database
    });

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

    // Перевірка наявності адміністратора
    const adminExists = await db.get('SELECT * FROM users WHERE role = ?', [ROLES.ADMIN]);

    if (!adminExists) {
        // Створення адміністратора за замовчуванням
        const hashedPassword = await bcrypt.hash('admin123', 10);
        await db.run(
            'INSERT INTO users (username, password, role, approved) VALUES (?, ?, ?, ?)',
            ['admin', hashedPassword, ROLES.ADMIN, 1]
        );

        console.log('Створено адміністратора за замовчуванням (admin/admin123)');

        // Додавання початкових даних
        await seedInitialData();
    }
}

// Функція для початкового заповнення бази даних
async function seedInitialData() {
    // Додавання кав'ярень
    await db.run(`
    INSERT INTO coffee_shops (name, address, latitude, longitude, working_hours)
    VALUES 
      ('CoffeeCup Центр', 'вул. Хрещатик, 22, Київ', 50.447, 30.522, '08:00 - 22:00'),
      ('CoffeeCup Поділ', 'вул. Сагайдачного, 15, Київ', 50.464, 30.516, '09:00 - 21:00')
  `);

    // Додавання товарів
    await db.run(`
    INSERT INTO products (name, description, price, category, image)
    VALUES 
      ('Еспресо', 'Класичний італійський еспресо', 30, 'Кава', 'espresso.jpg'),
      ('Капучино', 'Еспресо з молочною пінкою', 45, 'Кава', 'cappuccino.jpg'),
      ('Чізкейк', 'Класичний чізкейк з полуничним соусом', 65, 'Десерти', 'cheesecake.jpg')
  `);

    console.log('Додано початкові дані');
}

// Ініціалізація бази даних при запуску сервера
initDatabase().then(() => {
    console.log('База даних ініціалізована');
}).catch(err => {
    console.error('Помилка ініціалізації бази даних:', err);
});

// Middleware для перевірки токена JWT
const authenticateToken = async (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];

    if (!token) {
        return res.status(401).json({ error: 'Потрібна авторизація' });
    }

    try {
        const decoded = jwt.verify(token, JWT_SECRET);

        // Перевірка, чи існує користувач у базі даних
        const user = await db.get('SELECT id, username, role FROM users WHERE id = ?', [decoded.id]);

        if (!user) {
            throw new Error('Користувача не знайдено');
        }

        req.user = user;
        next();
    } catch (err) {
        return res.status(403).json({ error: 'Недійсний токен' });
    }
};

// Middleware для перевірки ролей
const checkRole = (roles) => {
    return (req, res, next) => {
        if (!req.user) {
            return res.status(401).json({ error: 'Потрібна авторизація' });
        }

        if (!roles.includes(req.user.role)) {
            return res.status(403).json({ error: 'Недостатньо прав' });
        }

        next();
    };
};

// Аутентифікація
app.post('/api/auth/login', async (req, res) => {
    const { username, password } = req.body;

    try {
        const user = await db.get('SELECT * FROM users WHERE username = ?', [username]);

        if (!user || !(await bcrypt.compare(password, user.password))) {
            return res.status(401).json({ error: 'Невірний логін або пароль' });
        }

        if (user.role === ROLES.MANAGER && !user.approved) {
            return res.status(403).json({ error: 'Ваш обліковий запис ще не затверджено адміністратором' });
        }

        const token = jwt.sign(
            { id: user.id, username: user.username, role: user.role },
            JWT_SECRET,
            { expiresIn: '24h' }
        );

        res.json({
            token,
            user: {
                id: user.id,
                username: user.username,
                role: user.role
            }
        });
    } catch (err) {
        console.error('Помилка авторизації:', err);
        res.status(500).json({ error: 'Помилка сервера' });
    }
});

// Реєстрація нового користувача
app.post('/api/auth/register', async (req, res) => {
    const { username, password, role } = req.body;

    try {
        // Перевірка, чи існує вже користувач з таким ім'ям
        const existingUser = await db.get('SELECT id FROM users WHERE username = ?', [username]);

        if (existingUser) {
            return res.status(400).json({ error: 'Користувач з таким ім\'ям вже існує' });
        }

        const hashedPassword = await bcrypt.hash(password, 10);

        // Визначаємо, чи потрібне затвердження
        const approved = role === ROLES.MANAGER ? 0 : 1;

        const result = await db.run(
            'INSERT INTO users (username, password, role, approved) VALUES (?, ?, ?, ?)',
            [username, hashedPassword, role || ROLES.CLIENT, approved]
        );

        const newUserId = result.lastID;

        // Для невразливої ролі повертаємо токен
        if (role !== ROLES.MANAGER) {
            const token = jwt.sign(
                { id: newUserId, username, role },
                JWT_SECRET,
                { expiresIn: '24h' }
            );

            return res.status(201).json({
                token,
                user: {
                    id: newUserId,
                    username,
                    role
                }
            });
        }

        res.status(201).json({ message: 'Реєстрація успішна. Очікуйте підтвердження адміністратором.' });
    } catch (err) {
        console.error('Помилка реєстрації:', err);
        res.status(500).json({ error: 'Помилка сервера' });
    }
});

// API для продуктів
app.get('/api/products', async (req, res) => {
    try {
        const products = await db.all('SELECT * FROM products');
        res.json(products);
    } catch (err) {
        console.error('Помилка отримання товарів:', err);
        res.status(500).json({ error: 'Помилка сервера' });
    }
});

app.get('/api/products/:id', async (req, res) => {
    try {
        const product = await db.get('SELECT * FROM products WHERE id = ?', [req.params.id]);

        if (!product) {
            return res.status(404).json({ error: 'Товар не знайдено' });
        }

        res.json(product);
    } catch (err) {
        console.error('Помилка отримання товару:', err);
        res.status(500).json({ error: 'Помилка сервера' });
    }
});

// CRUD для продуктів (тільки для адміністратора)
app.post('/api/products', authenticateToken, checkRole([ROLES.ADMIN]), async (req, res) => {
    const { name, description, price, category, image } = req.body;

    try {
        const result = await db.run(
            'INSERT INTO products (name, description, price, category, image) VALUES (?, ?, ?, ?, ?)',
            [name, description, price, category, image]
        );

        const newProduct = await db.get('SELECT * FROM products WHERE id = ?', [result.lastID]);
        res.status(201).json(newProduct);
    } catch (err) {
        console.error('Помилка створення товару:', err);
        res.status(500).json({ error: 'Помилка сервера' });
    }
});

app.put('/api/products/:id', authenticateToken, checkRole([ROLES.ADMIN]), async (req, res) => {
    const productId = parseInt(req.params.id);
    const { name, description, price, category, image } = req.body;

    try {
        const product = await db.get('SELECT * FROM products WHERE id = ?', [productId]);

        if (!product) {
            return res.status(404).json({ error: 'Товар не знайдено' });
        }

        await db.run(
            'UPDATE products SET name = ?, description = ?, price = ?, category = ?, image = ? WHERE id = ?',
            [name, description, price, category, image, productId]
        );

        const updatedProduct = await db.get('SELECT * FROM products WHERE id = ?', [productId]);
        res.json(updatedProduct);
    } catch (err) {
        console.error('Помилка оновлення товару:', err);
        res.status(500).json({ error: 'Помилка сервера' });
    }
});

app.delete('/api/products/:id', authenticateToken, checkRole([ROLES.ADMIN]), async (req, res) => {
    const productId = parseInt(req.params.id);

    try {
        // Перевірка, чи існує товар
        const product = await db.get('SELECT * FROM products WHERE id = ?', [productId]);

        if (!product) {
            return res.status(404).json({ error: 'Товар не знайдено' });
        }

        // Перевірка, чи використовується товар у замовленнях
        const usedInOrders = await db.get('SELECT COUNT(*) as count FROM order_items WHERE product_id = ?', [productId]);

        if (usedInOrders.count > 0) {
            return res.status(400).json({ error: 'Товар не можна видалити, оскільки він використовується в замовленнях' });
        }

        await db.run('DELETE FROM products WHERE id = ?', [productId]);
        res.status(204).send();
    } catch (err) {
        console.error('Помилка видалення товару:', err);
        res.status(500).json({ error: 'Помилка сервера' });
    }
});

// API для кав'ярень
app.get('/api/coffee-shops', async (req, res) => {
    try {
        const coffeeShops = await db.all(`
      SELECT cs.*, u.username as manager_name
      FROM coffee_shops cs
      LEFT JOIN users u ON cs.manager_id = u.id
    `);

        // Форматуємо результат
        const formattedShops = coffeeShops.map(shop => ({
            id: shop.id,
            name: shop.name,
            address: shop.address,
            location: {
                lat: shop.latitude,
                lng: shop.longitude
            },
            workingHours: shop.working_hours,
            managerId: shop.manager_id,
            managerName: shop.manager_name
        }));

        res.json(formattedShops);
    } catch (err) {
        console.error('Помилка отримання кав\'ярень:', err);
        res.status(500).json({ error: 'Помилка сервера' });
    }
});

app.get('/api/coffee-shops/:id', async (req, res) => {
    try {
        const coffeeShop = await db.get(`
      SELECT cs.*, u.username as manager_name
      FROM coffee_shops cs
      LEFT JOIN users u ON cs.manager_id = u.id
      WHERE cs.id = ?
    `, [req.params.id]);

        if (!coffeeShop) {
            return res.status(404).json({ error: 'Кав\'ярню не знайдено' });
        }

        // Форматуємо результат
        const formattedShop = {
            id: coffeeShop.id,
            name: coffeeShop.name,
            address: coffeeShop.address,
            location: {
                lat: coffeeShop.latitude,
                lng: coffeeShop.longitude
            },
            workingHours: coffeeShop.working_hours,
            managerId: coffeeShop.manager_id,
            managerName: coffeeShop.manager_name
        };

        res.json(formattedShop);
    } catch (err) {
        console.error('Помилка отримання кав\'ярні:', err);
        res.status(500).json({ error: 'Помилка сервера' });
    }
});

// CRUD для кав'ярень (для адміністратора та менеджера)
app.post('/api/coffee-shops', authenticateToken, checkRole([ROLES.ADMIN, ROLES.MANAGER]), async (req, res) => {
    const { name, address, location, workingHours } = req.body;

    try {
        const result = await db.run(
            'INSERT INTO coffee_shops (name, address, latitude, longitude, working_hours, manager_id) VALUES (?, ?, ?, ?, ?, ?)',
            [
                name,
                address,
                location.lat,
                location.lng,
                workingHours,
                req.user.role === ROLES.MANAGER ? req.user.id : null
            ]
        );

        const newCoffeeShop = await db.get(`
      SELECT cs.*, u.username as manager_name
      FROM coffee_shops cs
      LEFT JOIN users u ON cs.manager_id = u.id
      WHERE cs.id = ?
    `, [result.lastID]);

        // Форматуємо результат
        const formattedShop = {
            id: newCoffeeShop.id,
            name: newCoffeeShop.name,
            address: newCoffeeShop.address,
            location: {
                lat: newCoffeeShop.latitude,
                lng: newCoffeeShop.longitude
            },
            workingHours: newCoffeeShop.working_hours,
            managerId: newCoffeeShop.manager_id,
            managerName: newCoffeeShop.manager_name
        };

        res.status(201).json(formattedShop);
    } catch (err) {
        console.error('Помилка створення кав\'ярні:', err);
        res.status(500).json({ error: 'Помилка сервера' });
    }
});

app.put('/api/coffee-shops/:id', authenticateToken, checkRole([ROLES.ADMIN, ROLES.MANAGER]), async (req, res) => {
    const coffeeShopId = parseInt(req.params.id);
    const { name, address, location, workingHours } = req.body;

    try {
        const coffeeShop = await db.get('SELECT * FROM coffee_shops WHERE id = ?', [coffeeShopId]);

        if (!coffeeShop) {
            return res.status(404).json({ error: 'Кав\'ярню не знайдено' });
        }

        // Перевірка, чи може менеджер редагувати цю кав'ярню
        if (req.user.role === ROLES.MANAGER && coffeeShop.manager_id !== req.user.id) {
            return res.status(403).json({ error: 'Ви можете редагувати лише власні кав\'ярні' });
        }

        await db.run(
            'UPDATE coffee_shops SET name = ?, address = ?, latitude = ?, longitude = ?, working_hours = ? WHERE id = ?',
            [name, address, location.lat, location.lng, workingHours, coffeeShopId]
        );

        const updatedCoffeeShop = await db.get(`
      SELECT cs.*, u.username as manager_name
      FROM coffee_shops cs
      LEFT JOIN users u ON cs.manager_id = u.id
      WHERE cs.id = ?
    `, [coffeeShopId]);

        // Форматуємо результат
        const formattedShop = {
            id: updatedCoffeeShop.id,
            name: updatedCoffeeShop.name,
            address: updatedCoffeeShop.address,
            location: {
                lat: updatedCoffeeShop.latitude,
                lng: updatedCoffeeShop.longitude
            },
            workingHours: updatedCoffeeShop.working_hours,
            managerId: updatedCoffeeShop.manager_id,
            managerName: updatedCoffeeShop.manager_name
        };

        res.json(formattedShop);
    } catch (err) {
        console.error('Помилка оновлення кав\'ярні:', err);
        res.status(500).json({ error: 'Помилка сервера' });
    }
});

app.delete('/api/coffee-shops/:id', authenticateToken, checkRole([ROLES.ADMIN, ROLES.MANAGER]), async (req, res) => {
    const coffeeShopId = parseInt(req.params.id);

    try {
        const coffeeShop = await db.get('SELECT * FROM coffee_shops WHERE id = ?', [coffeeShopId]);

        if (!coffeeShop) {
            return res.status(404).json({ error: 'Кав\'ярню не знайдено' });
        }

        // Перевірка, чи може менеджер видаляти цю кав'ярню
        if (req.user.role === ROLES.MANAGER && coffeeShop.manager_id !== req.user.id) {
            return res.status(403).json({ error: 'Ви можете видаляти лише власні кав\'ярні' });
        }

        // SQLite підтримує каскадне видалення, тому замовлення видаляться автоматично
        await db.run('DELETE FROM coffee_shops WHERE id = ?', [coffeeShopId]);

        res.status(204).send();
    } catch (err) {
        console.error('Помилка видалення кав\'ярні:', err);
        res.status(500).json({ error: 'Помилка сервера' });
    }
});

// API для замовлень
app.post('/api/orders', authenticateToken, checkRole([ROLES.CLIENT]), async (req, res) => {
    const { coffeeShopId, items, datetime } = req.body;

    try {
        // Перевірка існування кав'ярні
        const coffeeShop = await db.get('SELECT * FROM coffee_shops WHERE id = ?', [coffeeShopId]);

        if (!coffeeShop) {
            return res.status(404).json({ error: 'Кав\'ярню не знайдено' });
        }

        // Перевірка наявності товарів
        for (const item of items) {
            const product = await db.get('SELECT * FROM products WHERE id = ?', [item.productId]);

            if (!product) {
                return res.status(404).json({ error: `Товар з ID ${item.productId} не знайдено` });
            }
        }

        // Створення замовлення
        await db.run('BEGIN TRANSACTION');

        const orderResult = await db.run(
            'INSERT INTO orders (user_id, coffee_shop_id, datetime, status) VALUES (?, ?, ?, ?)',
            [req.user.id, coffeeShopId, datetime, 'new']
        );

        const orderId = orderResult.lastID;

        // Додавання позицій замовлення
        for (const item of items) {
            await db.run(
                'INSERT INTO order_items (order_id, product_id, quantity) VALUES (?, ?, ?)',
                [orderId, item.productId, item.quantity]
            );
        }

        await db.run('COMMIT');

        // Отримання створеного замовлення з деталями
        const order = await getOrderWithDetails(orderId);

        res.status(201).json(order);
    } catch (err) {
        await db.run('ROLLBACK');
        console.error('Помилка створення замовлення:', err);
        res.status(500).json({ error: 'Помилка сервера' });
    }
});

// Функція для отримання замовлення з деталями
async function getOrderWithDetails(orderId) {
    const order = await db.get(`
    SELECT o.*, cs.name as coffee_shop_name, u.username
    FROM orders o
    JOIN coffee_shops cs ON o.coffee_shop_id = cs.id
    JOIN users u ON o.user_id = u.id
    WHERE o.id = ?
  `, [orderId]);

    if (!order) {
        return null;
    }

    const items = await db.all(`
    SELECT oi.*, p.name, p.price
    FROM order_items oi
    JOIN products p ON oi.product_id = p.id
    WHERE oi.order_id = ?
  `, [orderId]);

    return {
        id: order.id,
        userId: order.user_id,
        username: order.username,
        coffeeShopId: order.coffee_shop_id,
        coffeeShopName: order.coffee_shop_name,
        datetime: order.datetime,
        status: order.status,
        createdAt: order.created_at,
        updatedAt: order.updated_at,
        items: items.map(item => ({
            id: item.id,
            productId: item.product_id,
            productName: item.name,
            quantity: item.quantity,
            price: item.price
        }))
    };
}

app.get('/api/orders', authenticateToken, async (req, res) => {
    try {
        let orders = [];

        if (req.user.role === ROLES.CLIENT) {
            // Клієнт бачить тільки свої замовлення
            orders = await db.all(`
        SELECT o.*, cs.name as coffee_shop_name
        FROM orders o
        JOIN coffee_shops cs ON o.coffee_shop_id = cs.id
        WHERE o.user_id = ?
        ORDER BY o.created_at DESC
      `, [req.user.id]);
        } else if (req.user.role === ROLES.MANAGER) {
            // Менеджер бачить замовлення своїх кав'ярень
            orders = await db.all(`
        SELECT o.*, cs.name as coffee_shop_name, u.username
        FROM orders o
        JOIN coffee_shops cs ON o.coffee_shop_id = cs.id
        JOIN users u ON o.user_id = u.id
        WHERE cs.manager_id = ?
        ORDER BY o.created_at DESC
      `, [req.user.id]);
        } else if (req.user.role === ROLES.ADMIN) {
            // Адмін бачить усі замовлення
            orders = await db.all(`
        SELECT o.*, cs.name as coffee_shop_name, u.username
        FROM orders o
        JOIN coffee_shops cs ON o.coffee_shop_id = cs.id
        JOIN users u ON o.user_id = u.id
        ORDER BY o.created_at DESC
      `);
        }

        // Отримання деталей замовлень
        const ordersWithDetails = await Promise.all(
            orders.map(async (order) => {
                const items = await db.all(`
          SELECT oi.*, p.name, p.price
          FROM order_items oi
          JOIN products p ON oi.product_id = p.id
          WHERE oi.order_id = ?
        `, [order.id]);

                return {
                    id: order.id,
                    userId: order.user_id,
                    username: order.username,
                    coffeeShopId: order.coffee_shop_id,
                    coffeeShopName: order.coffee_shop_name,
                    datetime: order.datetime,
                    status: order.status,
                    createdAt: order.created_at,
                    updatedAt: order.updated_at,
                    items: items.map(item => ({
                        id: item.id,
                        productId: item.product_id,
                        productName: item.name,
                        quantity: item.quantity,
                        price: item.price
                    }))
                };
            })
        );

        res.json(ordersWithDetails);
    } catch (err) {
        console.error('Помилка отримання замовлень:', err);
        res.status(500).json({ error: 'Помилка сервера' });
    }
});

app.get('/api/orders/:id', authenticateToken, async (req, res) => {
    const orderId = parseInt(req.params.id);

    try {
        const order = await db.get(`
      SELECT o.*, cs.name as coffee_shop_name, u.username, cs.manager_id
      FROM orders o
      JOIN coffee_shops cs ON o.coffee_shop_id = cs.id
      JOIN users u ON o.user_id = u.id
      WHERE o.id = ?
    `, [orderId]);

        if (!order) {
            return res.status(404).json({ error: 'Замовлення не знайдено' });
        }

        // Перевірка прав доступу
        if (req.user.role === ROLES.CLIENT && order.user_id !== req.user.id) {
            return res.status(403).json({ error: 'Недостатньо прав' });
        }

        if (req.user.role === ROLES.MANAGER && order.manager_id !== req.user.id) {
            return res.status(403).json({ error: 'Недостатньо прав' });
        }

        const items = await db.all(`
      SELECT oi.*, p.name, p.price
      FROM order_items oi
      JOIN products p ON oi.product_id = p.id
      WHERE oi.order_id = ?
    `, [orderId]);

        const orderWithDetails = {
            id: order.id,
            userId: order.user_id,
            username: order.username,
            coffeeShopId: order.coffee_shop_id,
            coffeeShopName: order.coffee_shop_name,
            datetime: order.datetime,
            status: order.status,
            createdAt: order.created_at,
            updatedAt: order.updated_at,
            items: items.map(item => ({
                id: item.id,
                productId: item.product_id,
                productName: item.name,
                quantity: item.quantity,
                price: item.price
            }))
        };

        res.json(orderWithDetails);
    } catch (err) {
        console.error('Помилка отримання замовлення:', err);
        res.status(500).json({ error: 'Помилка сервера' });
    }
});

// Зміна статусу замовлення (тільки для менеджера та адміна)
app.put('/api/orders/:id/status', authenticateToken, checkRole([ROLES.MANAGER, ROLES.ADMIN]), async (req, res) => {
    const orderId = parseInt(req.params.id);
    const { status } = req.body;

    try {
        const order = await db.get(`
      SELECT o.*, cs.manager_id
      FROM orders o
      JOIN coffee_shops cs ON o.coffee_shop_id = cs.id
      WHERE o.id = ?
    `, [orderId]);

        if (!order) {
            return res.status(404).json({ error: 'Замовлення не знайдено' });
        }

        // Перевірка прав менеджера
        if (req.user.role === ROLES.MANAGER && order.manager_id !== req.user.id) {
            return res.status(403).json({ error: 'Недостатньо прав' });
        }

        // Валідація статусу
        const validStatuses = ['new', 'confirmed', 'ready', 'completed', 'cancelled'];
        if (!validStatuses.includes(status)) {
            return res.status(400).json({ error: 'Неправильний статус' });
        }

        await db.run(
            'UPDATE orders SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?',
            [status, orderId]
        );

        const updatedOrder = await getOrderWithDetails(orderId);
        res.json(updatedOrder);
    } catch (err) {
        console.error('Помилка оновлення статусу замовлення:', err);
        res.status(500).json({ error: 'Помилка сервера' });
    }
});

// API для управління користувачами (тільки для адміна)
app.get('/api/users', authenticateToken, checkRole([ROLES.ADMIN]), async (req, res) => {
    try {
        const users = await db.all(`
      SELECT id, username, role, approved
      FROM users
      ORDER BY id
    `);

        res.json(users);
    } catch (err) {
        console.error('Помилка отримання користувачів:', err);
        res.status(500).json({ error: 'Помилка сервера' });
    }
});

// Затвердження менеджера
app.put('/api/users/:id/approve', authenticateToken, checkRole([ROLES.ADMIN]), async (req, res) => {
    const userId = parseInt(req.params.id);

    try {
        const user = await db.get('SELECT * FROM users WHERE id = ?', [userId]);

        if (!user) {
            return res.status(404).json({ error: 'Користувача не знайдено' });
        }

        if (user.role !== ROLES.MANAGER) {
            return res.status(400).json({ error: 'Тільки менеджери потребують затвердження' });
        }

        await db.run('UPDATE users SET approved = 1 WHERE id = ?', [userId]);

        res.json({
            id: user.id,
            username: user.username,
            role: user.role,
            approved: 1
        });
    } catch (err) {
        console.error('Помилка затвердження менеджера:', err);
        res.status(500).json({ error: 'Помилка сервера' });
    }
});

// Видалення користувача
app.delete('/api/users/:id', authenticateToken, checkRole([ROLES.ADMIN]), async (req, res) => {
    const userId = parseInt(req.params.id);

    try {
        const user = await db.get('SELECT * FROM users WHERE id = ?', [userId]);

        if (!user) {
            return res.status(404).json({ error: 'Користувача не знайдено' });
        }

        // Не дозволяємо видаляти адміністратора
        if (user.role === ROLES.ADMIN) {
            return res.status(400).json({ error: 'Неможливо видалити адміністратора' });
        }

        // Видаляємо користувача (каскадне видалення через зовнішні ключі)
        await db.run('DELETE FROM users WHERE id = ?', [userId]);

        res.status(204).send();
    } catch (err) {
        console.error('Помилка видалення користувача:', err);
        res.status(500).json({ error: 'Помилка сервера' });
    }
});

// Обслуговування статичних файлів
app.get('*', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// Запуск сервера
app.listen(PORT, () => {
    console.log(`Сервер запущено на порту ${PORT}`);
});