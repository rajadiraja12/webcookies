require('dotenv').config(); // Load environment variables from .env

const express = require('express');
const mysql = require('mysql');
const bcrypt = require('bcryptjs');
const session = require('express-session');
const path = require('path');

const app = express();
const port = 3000;

const db = mysql.createPool({
    connectionLimit: 10,
    host: process.env.DB_HOST,
    user: process.env.DB_USER,
    password: process.env.DB_PASSWORD,
    database: process.env.DB_NAME
});

db.getConnection((err, connection) => {
    if (err) {
        console.error('Error connecting to MySQL:', err.stack);
        return;
    }
    console.log('Connected to MySQL as thread id ' + connection.threadId);
    connection.release();
});

// --- Middleware Setup ---
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.use(express.urlencoded({ extended: true })); // Untuk parsing data dari form
app.use(express.static(path.join(__dirname, 'public'))); // Jika ada file statis

app.use(session({
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: true,
    cookie: { maxAge: 60 * 60 * 1000 } // 1 jam
}));

const isAuthenticated = (req, res, next) => {
    if (req.session.userId) {
        return next();
    }
    res.redirect('/login');
};

const isAdmin = (req, res, next) => {
    if (req.session.role === 'admin') {
        return next();
    }
    res.status(403).send('akses ditolak anda bukan admin.');
}

app.get('/', (req, res) => {
    res.render('index', { 
        isLoggedIn: !!req.session.userId,
        username: req.session.username || null,
        role: req.session.role || null
    });
});

app.get('/register', (req, res) => {
    res.render('register', { message: null });
});

app.post('/register', async (req, res) => {
    const { username, password } = req.body;

    if (!username || !password) {
        return res.render('register', { message: 'Username dan password wajib diisi!' });
    }

    try {
        const hashedPassword = await bcrypt.hash(password, 10);

        const role = 'member';

        const sql = 'INSERT INTO users (username, password, role) VALUES (?, ?, ?)';
        db.query(sql, [username, hashedPassword, role], (err, result) => {
            if (err) {
                console.error('MySQL error on registration:', err);
                return res.render('register', { message: 'Username sudah digunakan.' });
            }
            res.redirect('/login');
        });

    } catch (error) {
        console.error('Error during registration:', error);
        res.render('register', { message: 'Terjadi kesalahan server.' });
    }
});

app.get('/login', (req, res) => {
    res.render('login', { message: null });
});

app.post('/login', (req, res) => {
    const { username, password } = req.body;
    if (!username || !password) {
        return res.render('login', { message: 'Username dan password wajib diisi.' });
    }
    const sql = 'SELECT id, username, password, role FROM users WHERE username = ?';

    db.query(sql, [username], async (err, results) => {
        if (err) {
            console.error('MySQL error on login:', err);
            return res.render('login', { message: 'Terjadi kesalahan server.' });
        }

        const user = results[0];

        if (!user) {
            return res.render('login', { message: 'Username atau password salah.' });
        }

        const isMatch = await bcrypt.compare(password, user.password);

        if (isMatch) {
            req.session.userId = user.id;
            req.session.username = user.username;
            req.session.role = user.role;
            if (user.role === 'admin') {
                return res.redirect('/admin/dashboard');
            } else {
                return res.redirect('/member/dashboard');
            }
        } else {
            return res.render('login', { message: 'Username atau password salah.' });
        }
    });
});

app.get('/logout', (req, res) => {
    req.session.destroy(err => {
        if (err) {
            console.error('Error destroying session:', err);
        }
        res.redirect('/');
    });
});

app.get('/admin/dashboard', isAuthenticated, isAdmin, (req, res) => {
    res.render('admin_dashboard',{
        username : req.session.username,
        role : req.session.role
    })
});

app.get('/member/dashboard', isAuthenticated, (req, res) => {
    res.render('member_dashboard',{
        username : req.session.username,
        role : req.session.role
    })
});

app.listen(port, () => {
    console.log(`Server berjalan di http://localhost:${port}`);
});