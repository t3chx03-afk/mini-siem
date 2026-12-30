const crypto = require('crypto');
const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const { pool } = require('./db');

module.exports = function (app) {
  const SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');

  app.use(session({
    secret: SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: { httpOnly: true, sameSite: 'lax', maxAge: 8 * 3600 * 1000 },
  }));
  app.use(express.urlencoded({ extended: false }));

  const pagina = (erro) => `<!doctype html><html lang="pt"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Mini-SIEM — Entrar</title><style>
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;
background:#0b1220;color:#e5e7eb;font-family:system-ui,sans-serif}
form{background:#111a2e;padding:2rem;border-radius:12px;width:300px;box-shadow:0 10px 30px #0006}
h1{font-size:1.1rem;margin:0 0 1.2rem;text-align:center}
label{display:block;font-size:.8rem;margin:.8rem 0 .3rem;color:#9ca3af}
input{width:100%;box-sizing:border-box;padding:.6rem;border-radius:8px;border:1px solid #243049;
background:#0b1220;color:#e5e7eb}
button{width:100%;margin-top:1.2rem;padding:.6rem;border:0;border-radius:8px;
background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
.erro{color:#f87171;font-size:.8rem;margin-top:.8rem;text-align:center}
</style></head><body>
<form method="POST" action="/login">
<h1>Mini-SIEM</h1>
<label>Utilizador</label><input name="user" autofocus>
<label>Palavra-passe</label><input name="pass" type="password">
<button>Entrar</button>
${erro ? '<div class="erro">Credenciais invalidas</div>' : ''}
</form></body></html>`;

  app.get('/login', (req, res) => res.send(pagina(req.query.erro)));

  app.post('/login', async (req, res) => {
    const { user = '', pass = '' } = req.body;
    try {
      const [rows] = await pool.query(
        'SELECT password_hash FROM dash_users WHERE username = ? LIMIT 1',
        [user]
      );
      if (rows.length && bcrypt.compareSync(pass, rows[0].password_hash)) {
        req.session.auth = true;
        return res.redirect('/');
      }
    } catch (e) {
      console.error('[login]', e.message);
    }
    res.redirect('/login?erro=1');
  });

  app.get('/logout', (req, res) => req.session.destroy(() => res.redirect('/login')));

  app.use((req, res, next) => {
    if (req.session && req.session.auth) return next();
    if (req.path === '/login') return next();
    if (req.path.startsWith('/api')) return res.status(401).json({ error: 'Nao autenticado' });
    res.redirect('/login');
  });
};
