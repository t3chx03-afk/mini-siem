const readline = require('readline');
const bcrypt = require('bcryptjs');
const { pool } = require('./db');

function pergunta(texto, oculto = false) {
  return new Promise((resolve) => {
    process.stdout.write(texto);
    if (!oculto) {
      const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
      rl.question('', (ans) => { rl.close(); resolve(ans); });
    } else {
      const stdin = process.stdin;
      stdin.setRawMode(true); stdin.resume();
      let s = '';
      const onData = (ch) => {
        ch = ch.toString();
        if (ch === '\r' || ch === '\n' || ch === '\u0004') {
          stdin.setRawMode(false); stdin.pause();
          stdin.removeListener('data', onData);
          process.stdout.write('\n'); resolve(s);
        } else if (ch === '\u0003') { process.exit(1); }
        else if (ch === '\u007f') { s = s.slice(0, -1); }
        else s += ch;
      };
      stdin.on('data', onData);
    }
  });
}

(async () => {
  await pool.query(`CREATE TABLE IF NOT EXISTS dash_users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(64) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
  )`);
  const user = (await pergunta('Utilizador: ')).trim();
  const pass = await pergunta('Password: ', true);
  if (!user || !pass) { console.log('Cancelado.'); process.exit(1); }
  const hash = bcrypt.hashSync(pass, 12);
  await pool.query(
    'INSERT INTO dash_users (username, password_hash) VALUES (?, ?) ON DUPLICATE KEY UPDATE password_hash = VALUES(password_hash)',
    [user, hash]
  );
  console.log('Utilizador guardado na base de dados: ' + user);
  process.exit(0);
})().catch(e => { console.error('Erro:', e.message); process.exit(1); });
