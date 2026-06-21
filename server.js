const express = require('express');
const session = require('express-session');
const SQLiteStore = require('connect-sqlite3')(session);
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcryptjs');
const path = require('path');

const app = express();
const PORT = 3000;

const db = new sqlite3.Database('./database.sqlite');

db.serialize(() => {
  db.run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);

  // Demo admin korisnik: admin@example.com / Admin123!
  db.get('SELECT id FROM users WHERE email = ?', ['admin@example.com'], async (err, row) => {
    if (!row) {
      const hash = await bcrypt.hash('Admin123!', 12);
      db.run(
        'INSERT INTO users (name, email, password_hash, role) VALUES (?, ?, ?, ?)',
        ['Administrator', 'admin@example.com', hash, 'admin']
      );
    }
  });
});

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.use(express.static(path.join(__dirname, 'public')));
app.use(express.urlencoded({ extended: false }));

app.use(session({
  store: new SQLiteStore({ db: 'sessions.sqlite', dir: './' }),
  secret: 'promijeni-ovo-u-.env-datoteci',
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    maxAge: 1000 * 60 * 60
  }
}));

app.use((req, res, next) => {
  res.locals.user = req.session.user || null;
  next();
});

function validateName(name) {
  return typeof name === 'string' && name.trim().length >= 2 && name.trim().length <= 60;
}

function validateEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function validatePassword(password) {
  return typeof password === 'string' && password.length >= 8;
}

function requireAuth(req, res, next) {
  if (!req.session.user) return res.redirect('/login');
  next();
}

function requireAdmin(req, res, next) {
  if (!req.session.user) return res.redirect('/login');
  if (req.session.user.role !== 'admin') return res.status(403).render('error', { message: 'Nemate pristup administratorskoj stranici.' });
  next();
}

app.get('/', (req, res) => {
  res.render('home');
});

app.get('/register', (req, res) => {
  res.render('register', { error: null, values: {} });
});

app.post('/register', async (req, res) => {
  const name = (req.body.name || '').trim();
  const email = (req.body.email || '').trim().toLowerCase();
  const password = req.body.password || '';

  if (!validateName(name)) {
    return res.status(400).render('register', { error: 'Ime mora imati između 2 i 60 znakova.', values: { name, email } });
  }

  if (!validateEmail(email)) {
    return res.status(400).render('register', { error: 'Unesite ispravnu email adresu.', values: { name, email } });
  }

  if (!validatePassword(password)) {
    return res.status(400).render('register', { error: 'Lozinka mora imati najmanje 8 znakova.', values: { name, email } });
  }

  const passwordHash = await bcrypt.hash(password, 12);

  db.run(
    'INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)',
    [name, email, passwordHash],
    function (err) {
      if (err) {
        return res.status(400).render('register', { error: 'Korisnik s tim emailom već postoji.', values: { name, email } });
      }
      res.redirect('/login?registered=1');
    }
  );
});

app.get('/login', (req, res) => {
  res.render('login', { error: null, registered: req.query.registered === '1' });
});

app.post('/login', (req, res) => {
  const email = (req.body.email || '').trim().toLowerCase();
  const password = req.body.password || '';

  if (!validateEmail(email) || !password) {
    return res.status(400).render('login', { error: 'Unesite ispravan email i lozinku.', registered: false });
  }

  db.get('SELECT * FROM users WHERE email = ?', [email], async (err, user) => {
    if (err || !user) {
      return res.status(401).render('login', { error: 'Pogrešan email ili lozinka.', registered: false });
    }

    const passwordOk = await bcrypt.compare(password, user.password_hash);
    if (!passwordOk) {
      return res.status(401).render('login', { error: 'Pogrešan email ili lozinka.', registered: false });
    }

    req.session.user = {
      id: user.id,
      name: user.name,
      email: user.email,
      role: user.role
    };

    res.redirect('/profile');
  });
});

app.get('/profile', requireAuth, (req, res) => {
  db.get('SELECT id, name, email, role, created_at FROM users WHERE id = ?', [req.session.user.id], (err, user) => {
    if (err || !user) return res.redirect('/logout');
    res.render('profile', { profileUser: user });
  });
});

app.get('/admin', requireAdmin, (req, res) => {
  db.all('SELECT id, name, email, role, created_at FROM users ORDER BY id DESC', [], (err, users) => {
    if (err) return res.status(500).render('error', { message: 'Greška pri dohvaćanju korisnika.' });
    res.render('admin', { users });
  });
});

app.post('/logout', (req, res) => {
  req.session.destroy(() => {
    res.clearCookie('connect.sid');
    res.redirect('/login');
  });
});

app.use((req, res) => {
  res.status(404).render('error', { message: 'Stranica nije pronađena.' });
});

app.listen(PORT, () => {
  console.log(`Aplikacija radi na http://localhost:${PORT}`);
});
