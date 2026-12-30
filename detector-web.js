// Padrões suspeitos no URL de um pedido HTTP
const ASSINATURAS = [
  { nome: 'sql_injection', severidade: 'alta',   re: /union\s+select|(?:or|and)\s+['"]?\d+['"]?\s*=\s*['"]?\d|order\s+by\s+\d|'\s*--|sleep\s*\(/i },
  { nome: 'xss',           severidade: 'media',  re: /<script|onerror\s*=|javascript:/i },
  { nome: 'path_traversal',severidade: 'alta',   re: /\.\.\/|\.\.\\|\/etc\/passwd/i },
];

// Olha para um pedido e devolve a assinatura que corresponde, ou null
function classifyWeb(event) {
  if (event.type !== 'http_request') return null;
  const alvo = event.url + ' ' + event.userAgent;
  for (const a of ASSINATURAS) {
    if (a.re.test(alvo)) {
      return { rule: 'web_' + a.nome, severity: a.severidade };
    }
  }
  return null;
}

module.exports = { classifyWeb };
