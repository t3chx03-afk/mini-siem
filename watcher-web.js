const { spawn } = require('child_process');
const readline = require('readline');
const { execFile } = require('child_process');
const { parseWebLine } = require('./parser-web');
const { classifyWeb } = require('./detector-web');
const { pool } = require('./db');
const { sendTelegram } = require('./notifier');

const LOG_FILE = process.env.WEB_LOG || '/var/log/dvwa/access.log';
const COOLDOWN_MINUTES = 5;
const SCAN_WINDOW_SEC = 60;
const SCAN_THRESHOLD = 30;
const IGNORAR = /favicon\.ico|robots\.txt|\.(png|jpg|jpeg|gif|css|js|woff2?|svg|ico)(\?|$)/i;

function ehSeguro(ip) {
  return ip.startsWith('127.') || ip === '::1' || ip.startsWith('172.') ||
         /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(ip);
}
function bloquear(ip) {
  if (ehSeguro(ip)) { console.log(`(nao bloqueado, IP de confianca: ${ip})`); return; }
  execFile('sudo', ['-n', 'fail2ban-client', 'set', 'siem-web', 'banip', ip], (err) => {
    if (err) console.error('[ban] erro:', err.message);
    else console.log(`>>> IP BLOQUEADO: ${ip}`);
  });
}

async function inCooldown(rule, ip) {
  const [rows] = await pool.execute(
    `SELECT COUNT(*) AS total FROM alerts
     WHERE rule = ? AND ip = ? AND last_seen >= DATE_SUB(NOW(), INTERVAL ? MINUTE)`,
    [rule, ip, COOLDOWN_MINUTES]
  );
  return rows[0].total > 0;
}

const tail = spawn('tail', ['-F', '-n', '0', LOG_FILE]);
const rl = readline.createInterface({ input: tail.stdout });
console.log(`A vigiar ${LOG_FILE} (web)...`);

rl.on('line', async (line) => {
  const event = parseWebLine(line);
  if (!event) return;

  try {
    const hit = classifyWeb(event);

    if (hit) {
      console.log(`!!! ATAQUE WEB [${hit.severity.toUpperCase()}] ${hit.rule}: ${event.ip} ${event.url}`);
      await pool.execute(
        `INSERT INTO events (ts, host, type, username, method, ip, port)
         VALUES (NOW(3), ?, ?, ?, ?, ?, NULL)`,
        ['dvwa', 'http_' + hit.rule.replace('web_', ''), event.url.slice(0, 64), event.method, event.ip]
      );
      if (await inCooldown(hit.rule, event.ip)) return;
      await pool.execute(
        `INSERT INTO alerts (rule, severity, ip, count, first_seen, last_seen)
         VALUES (?, ?, ?, 1, NOW(), NOW())`,
        [hit.rule, hit.severity, event.ip]
      );
      bloquear(event.ip);
      await sendTelegram(
        `ALERTA WEB ${hit.severity.toUpperCase()}: ${hit.rule}\n` +
        `IP: ${event.ip}\n` +
        `Pedido: ${event.method} ${event.url}\n`
      );
      return;
    }

    if (event.status >= 400 && !IGNORAR.test(event.url)) {
      await pool.execute(
        `INSERT INTO events (ts, host, type, username, method, ip, port)
         VALUES (NOW(3), ?, 'web_error', ?, ?, ?, NULL)`,
        ['dvwa', event.url.slice(0, 64), event.method, event.ip]
      );
      const [rows] = await pool.execute(
        `SELECT COUNT(*) AS total FROM events
         WHERE ip = ? AND type = 'web_error'
           AND ts >= DATE_SUB(NOW(3), INTERVAL ? SECOND)`,
        [event.ip, SCAN_WINDOW_SEC]
      );
      const total = rows[0].total;
      if (total >= SCAN_THRESHOLD) {
        console.log(`!!! VARREDURA [ALTA] web_scan: ${event.ip} (${total} erros em ${SCAN_WINDOW_SEC}s)`);
        if (await inCooldown('web_scan', event.ip)) return;
        await pool.execute(
          `INSERT INTO alerts (rule, severity, ip, count, first_seen, last_seen)
           VALUES ('web_scan', 'alta', ?, ?, NOW(), NOW())`,
          [event.ip, total]
        );
        bloquear(event.ip);
        await sendTelegram(
          `ALERTA WEB ALTA: web_scan (varredura)\n` +
          `IP: ${event.ip}\n` +
          `${total} pedidos com erro em ${SCAN_WINDOW_SEC}s\n`
        );
      }
    }
  } catch (err) {
    console.error('[web] Erro:', err.message);
  }
});

tail.on('close', (code) => {
  console.error(`O tail (web) terminou (código ${code})`);
  process.exit(1);
});
