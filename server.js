const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const bodyParser = require('body-parser');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const app = express();
const PORT = 3000;
const SECRET_KEY = 'whatsapp-secret-key-2024';

app.use(cors());
app.use(bodyParser.json());

// База данных
const db = new sqlite3.Database('./whatsapp.db');

// Создаем таблицы
db.serialize(() => {
    // Пользователи
    db.run(`CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        phone TEXT UNIQUE NOT NULL,
        name TEXT NOT NULL,
        password TEXT NOT NULL,
        avatar TEXT DEFAULT '👤',
        status TEXT DEFAULT 'В сети',
        last_seen DATETIME DEFAULT CURRENT_TIMESTAMP,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);

    // Сообщения
    db.run(`CREATE TABLE IF NOT EXISTS messages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        sender_id INTEGER NOT NULL,
        receiver_id INTEGER NOT NULL,
        message TEXT NOT NULL,
        timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
        is_read BOOLEAN DEFAULT 0,
        FOREIGN KEY (sender_id) REFERENCES users(id),
        FOREIGN KEY (receiver_id) REFERENCES users(id)
    )`);

    // Контакты (друзья)
    db.run(`CREATE TABLE IF NOT EXISTS contacts (
        user_id INTEGER NOT NULL,
        contact_id INTEGER NOT NULL,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY (user_id, contact_id),
        FOREIGN KEY (user_id) REFERENCES users(id),
        FOREIGN KEY (contact_id) REFERENCES users(id)
    )`);
});

// Проверка токена
const authenticateToken = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];
    
    if (!token) return res.sendStatus(401);
    
    jwt.verify(token, SECRET_KEY, (err, user) => {
        if (err) return res.sendStatus(403);
        req.user = user;
        next();
    });
};

// ========== АВТОРИЗАЦИЯ ==========

// Регистрация
app.post('/api/register', async (req, res) => {
    const { phone, name, password } = req.body;
    
    if (!phone || !name || !password) {
        return res.status(400).json({ error: 'Все поля обязательны' });
    }
    
    try {
        const hashedPassword = await bcrypt.hash(password, 10);
        
        db.run(
            'INSERT INTO users (phone, name, password) VALUES (?, ?, ?)',
            [phone, name, hashedPassword],
            function(err) {
                if (err) {
                    return res.status(400).json({ error: 'Номер уже используется' });
                }
                
                const token = jwt.sign(
                    { id: this.lastID, phone: phone, name: name },
                    SECRET_KEY,
                    { expiresIn: '7d' }
                );
                
                res.json({ 
                    token, 
                    user: { 
                        id: this.lastID, 
                        phone, 
                        name,
                        avatar: '👤',
                        status: 'В сети'
                    } 
                });
            }
        );
    } catch (error) {
        res.status(500).json({ error: 'Ошибка сервера' });
    }
});

// Вход
app.post('/api/login', (req, res) => {
    const { phone, password } = req.body;
    
    db.get('SELECT * FROM users WHERE phone = ?', [phone], async (err, user) => {
        if (err || !user) {
            return res.status(400).json({ error: 'Пользователь не найден' });
        }
        
        try {
            const validPassword = await bcrypt.compare(password, user.password);
            if (!validPassword) {
                return res.status(400).json({ error: 'Неверный пароль' });
            }
            
            const token = jwt.sign(
                { id: user.id, phone: user.phone, name: user.name },
                SECRET_KEY,
                { expiresIn: '7d' }
            );
            
            db.run('UPDATE users SET status = ?, last_seen = CURRENT_TIMESTAMP WHERE id = ?', ['В сети', user.id]);
            
            res.json({ 
                token, 
                user: { 
                    id: user.id, 
                    phone: user.phone, 
                    name: user.name,
                    avatar: user.avatar || '👤',
                    status: 'В сети'
                } 
            });
        } catch (error) {
            res.status(500).json({ error: 'Ошибка сервера' });
        }
    });
});

// ========== ПОЛЬЗОВАТЕЛИ И КОНТАКТЫ ==========

// Поиск пользователей по номеру
app.get('/api/users/search', authenticateToken, (req, res) => {
    const { phone } = req.query;
    const userId = req.user.id;
    
    if (!phone) {
        return res.status(400).json({ error: 'Введите номер телефона' });
    }
    
    db.get(
        `SELECT id, phone, name, avatar, status, last_seen 
         FROM users 
         WHERE phone = ? AND id != ?`,
        [phone, userId],
        (err, user) => {
            if (err) {
                return res.status(500).json({ error: 'Ошибка поиска' });
            }
            
            if (!user) {
                return res.status(404).json({ error: 'Пользователь не найден' });
            }
            
            res.json(user);
        }
    );
});

// Добавить контакт
app.post('/api/contacts', authenticateToken, (req, res) => {
    const { contact_phone } = req.body;
    const userId = req.user.id;
    
    if (!contact_phone) {
        return res.status(400).json({ error: 'Введите номер телефона' });
    }
    
    // Находим пользователя по номеру
    db.get('SELECT id FROM users WHERE phone = ?', [contact_phone], (err, contact) => {
        if (err || !contact) {
            return res.status(404).json({ error: 'Пользователь не найден' });
        }
        
        if (contact.id === userId) {
            return res.status(400).json({ error: 'Нельзя добавить себя' });
        }
        
        // Проверяем, не добавлен ли уже
        db.get(
            'SELECT * FROM contacts WHERE user_id = ? AND contact_id = ?',
            [userId, contact.id],
            (err, existing) => {
                if (err) {
                    return res.status(500).json({ error: 'Ошибка базы данных' });
                }
                
                if (existing) {
                    return res.status(400).json({ error: 'Контакт уже добавлен' });
                }
                
                // Добавляем контакт
                db.run(
                    'INSERT INTO contacts (user_id, contact_id) VALUES (?, ?)',
                    [userId, contact.id],
                    (err) => {
                        if (err) {
                            return res.status(500).json({ error: 'Ошибка добавления' });
                        }
                        
                        res.json({ success: true, message: 'Контакт добавлен' });
                    }
                );
            }
        );
    });
});

// Получить мои контакты
app.get('/api/contacts', authenticateToken, (req, res) => {
    const userId = req.user.id;
    
    const query = `
        SELECT u.id, u.phone, u.name, u.avatar, u.status, u.last_seen,
               (SELECT message FROM messages 
                WHERE (sender_id = u.id AND receiver_id = ?) 
                   OR (sender_id = ? AND receiver_id = u.id)
                ORDER BY timestamp DESC LIMIT 1) as last_message,
               (SELECT timestamp FROM messages 
                WHERE (sender_id = u.id AND receiver_id = ?) 
                   OR (sender_id = ? AND receiver_id = u.id)
                ORDER BY timestamp DESC LIMIT 1) as last_message_time,
               (SELECT COUNT(*) FROM messages 
                WHERE sender_id = u.id AND receiver_id = ? AND is_read = 0) as unread_count
        FROM contacts c
        JOIN users u ON c.contact_id = u.id
        WHERE c.user_id = ?
        ORDER BY last_message_time DESC NULLS LAST, u.name ASC
    `;
    
    db.all(query, [userId, userId, userId, userId, userId, userId], (err, contacts) => {
        if (err) {
            console.error(err);
            return res.status(500).json({ error: 'Ошибка базы данных' });
        }
        
        res.json(contacts || []);
    });
});

// Удалить контакт
app.delete('/api/contacts/:contactId', authenticateToken, (req, res) => {
    const userId = req.user.id;
    const contactId = req.params.contactId;
    
    db.run(
        'DELETE FROM contacts WHERE user_id = ? AND contact_id = ?',
        [userId, contactId],
        function(err) {
            if (err) {
                return res.status(500).json({ error: 'Ошибка удаления' });
            }
            
            if (this.changes === 0) {
                return res.status(404).json({ error: 'Контакт не найден' });
            }
            
            res.json({ success: true, message: 'Контакт удален' });
        }
    );
});

// ========== СООБЩЕНИЯ ==========

// Получить сообщения с контактом
app.get('/api/messages/:contactId', authenticateToken, (req, res) => {
    const userId = req.user.id;
    const contactId = req.params.contactId;
    
    const query = `
        SELECT m.*, 
               u_sender.name as sender_name,
               u_sender.avatar as sender_avatar
        FROM messages m
        LEFT JOIN users u_sender ON m.sender_id = u_sender.id
        WHERE (m.sender_id = ? AND m.receiver_id = ?)
           OR (m.sender_id = ? AND m.receiver_id = ?)
        ORDER BY m.timestamp ASC
    `;
    
    db.all(query, [userId, contactId, contactId, userId], (err, messages) => {
        if (err) {
            console.error(err);
            return res.status(500).json({ error: 'Ошибка базы данных' });
        }
        
        // Помечаем как прочитанные
        db.run(
            'UPDATE messages SET is_read = 1 WHERE sender_id = ? AND receiver_id = ? AND is_read = 0',
            [contactId, userId]
        );
        
        res.json(messages || []);
    });
});

// Отправить сообщение
app.post('/api/messages', authenticateToken, (req, res) => {
    const { receiver_id, message } = req.body;
    const sender_id = req.user.id;
    
    if (!receiver_id || !message) {
        return res.status(400).json({ error: 'Получатель и сообщение обязательны' });
    }
    
    // Проверяем, есть ли контакт
    db.get(
        'SELECT * FROM contacts WHERE user_id = ? AND contact_id = ?',
        [sender_id, receiver_id],
        (err, contact) => {
            if (err || !contact) {
                return res.status(403).json({ error: 'Этот пользователь не в ваших контактах' });
            }
            
            db.run(
                'INSERT INTO messages (sender_id, receiver_id, message) VALUES (?, ?, ?)',
                [sender_id, receiver_id, message],
                function(err) {
                    if (err) {
                        console.error(err);
                        return res.status(500).json({ error: 'Ошибка отправки' });
                    }
                    
                    const messageId = this.lastID;
                    
                    // Обновляем время последнего онлайна
                    db.run('UPDATE users SET last_seen = CURRENT_TIMESTAMP WHERE id = ?', [sender_id]);
                    
                    res.json({ 
                        id: messageId, 
                        sender_id, 
                        receiver_id, 
                        message,
                        timestamp: new Date().toISOString(),
                        sender_name: req.user.name
                    });
                }
            );
        }
    );
});

// ========== ПРОФИЛЬ ==========

// Получить мой профиль
app.get('/api/me', authenticateToken, (req, res) => {
    db.get(
        'SELECT id, phone, name, avatar, status, last_seen FROM users WHERE id = ?',
        [req.user.id],
        (err, user) => {
            if (err || !user) {
                return res.status(404).json({ error: 'Пользователь не найден' });
            }
            res.json(user);
        }
    );
});

// Обновить профиль
app.put('/api/me', authenticateToken, (req, res) => {
    const { name, avatar, status } = req.body;
    const userId = req.user.id;
    
    const updates = [];
    const params = [];
    
    if (name) {
        updates.push('name = ?');
        params.push(name);
    }
    if (avatar) {
        updates.push('avatar = ?');
        params.push(avatar);
    }
    if (status) {
        updates.push('status = ?');
        params.push(status);
    }
    
    if (updates.length === 0) {
        return res.status(400).json({ error: 'Нет данных для обновления' });
    }
    
    params.push(userId);
    
    db.run(
        `UPDATE users SET ${updates.join(', ')} WHERE id = ?`,
        params,
        function(err) {
            if (err) {
                return res.status(500).json({ error: 'Ошибка обновления' });
            }
            res.json({ success: true });
        }
    );
});

// Статус онлайн
app.post('/api/online', authenticateToken, (req, res) => {
    db.run(
        'UPDATE users SET status = ?, last_seen = CURRENT_TIMESTAMP WHERE id = ?',
        ['В сети', req.user.id],
        (err) => {
            if (err) {
                return res.status(500).json({ error: 'Ошибка' });
            }
            res.json({ success: true });
        }
    );
});

// Статус офлайн
app.post('/api/offline', authenticateToken, (req, res) => {
    const now = new Date();
    const hours = now.getHours().toString().padStart(2, '0');
    const minutes = now.getMinutes().toString().padStart(2, '0');
    const status = `Был в сети в ${hours}:${minutes}`;
    
    db.run(
        'UPDATE users SET status = ? WHERE id = ?',
        [status, req.user.id],
        (err) => {
            if (err) {
                return res.status(500).json({ error: 'Ошибка' });
            }
            res.json({ success: true });
        }
    );
});

// ========== ЗАПУСК СЕРВЕРА ==========

app.listen(PORT, () => {
    console.log(`✅ Сервер запущен: http://localhost:${PORT}`);
    console.log(`📁 База данных: whatsapp.db`);
    console.log(`🔑 Секретный ключ: ${SECRET_KEY}`);
    console.log('🚀 Готов к работе!');
});

// Обработка выключения
process.on('SIGINT', () => {
    db.close();
    process.exit();
});