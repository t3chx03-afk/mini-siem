const { spawn } = require('child_process');
const readline = require('readline');
const { parseWebLine } = require('./parser-web');
const { classifyWeb } = require('./detector-web');
const { pool } = require('./db');
const { sendTelegram } = require('./notifier');

const LOG_FILE = process.env.WEB_LOG || '/var/log/dvwa/access.log';
const COOLDOWN_MINUTES = 5;

const tail = spawn('tail', ['-F', '-n', '0', LOG_FILE]);
const rl = readline.createInterface({ input: tail.stdout });
console.log(`A vigiar ${LOG_FILE} (web)...`);

async function inCooldown(rule, ip) {
  const [rows] = await pool.execute(
    `SELECT COUNT(*) AS total FROM alerts
     WHERE rule = ? AND ip = ? AND last_seen >= DATE_SUB(NOW(), INTERVAL ? MINUTE)`,
    [rule, ip, COOLDOWN_MINUTES]
  );
  return rows[0].total > 0;
}

rl.on('line', async (line) => {
  const event = parseWebLine(line);
  if (!event) return;
  const hit = classifyWeb(event);
  if (!hit) return;

  console.log(`!!! ATAQUE WEB [${hit.severity.toUpperCase()}] ${hit.rule}: ${event.ip} ${event.url}`);

  try {
    await pool.execute(
      `INSERT INTO events (ts, host, type, username, method, ip, port)
       VALUES (NOW(3), ?, ?, ?, ?, ?, NULL)`,
      ["dvwa", "http_" + hit.rule.replace("web_", ""), event.url.slice(0, 64), event.method, event.ip]
    );
    if (await inCooldown(hit.rule, event.ip)) return;
    await pool.execute(
      `INSERT INTO alerts (rule, severity, ip, count, first_seen, last_seen)
       VALUES (?, ?, ?, 1, NOW(), NOW())`,
      [hit.rule, hit.severity, event.ip]
    );
    await sendTelegram(
      `ALERTA WEB ${hit.severity.toUpperCase()}: ${hit.rule}\n` +
      `IP: ${event.ip}\n` +
      `Pedido: ${event.method} ${event.url}\n`
    );
  } catch (err) {
    console.error('[web] Erro:', err.message);
  }
});

tail.on('close', (code) => {
  console.error(`O tail (web) terminou (código ${code})`);
  process.exit(1);
});
