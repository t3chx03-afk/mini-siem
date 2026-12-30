// Formato "combined" do Apache:
// IP - - [data] "METODO /url HTTP/1.1" codigo tamanho "referer" "user-agent"
const LINE = /^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+) [^"]*" (\d{3}) \S+ "[^"]*" "([^"]*)"/;

function parseWebLine(line) {
  const m = line.match(LINE);
  if (!m) return null;

  const [, ip, rawDate, method, url, status, userAgent] = m;

  return {
    type: 'http_request',
    ip,
    rawDate,
    method,
    url: decodeURIComponent(url.replace(/\+/g, " ")),  // transforma %27 em '
    rawUrl: url,
    status: Number(status),
    userAgent,
  };
}

module.exports = { parseWebLine };
