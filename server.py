#!/usr/bin/env python3
"""
Soulseek Streaming PoC v8 — исправлен handshake на основе Soulseek.NET/ListenerHandler.cs
pip install websockets

Ключевое открытие из ListenerHandler.cs:
  - Incoming PeerInit  → прямое соединение (пир пришёл сам)
  - Incoming PierceFirewall → мы ответили на ConnectToPeer, регистрируем и читаем messages
  - При indirect (ConnectToPeer от сервера): шлём ТОЛЬКО PierceFirewall, НЕ PeerInit следом
"""

import hashlib, json, logging, random, socket, struct, threading
import time, urllib.parse, zlib
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import websockets, asyncio

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger("slsk")

SERVER_HOST = "server.slsknet.org"
SERVER_PORT = 2416
WEB_PORT    = 8080
WS_PORT     = 8081
PEER_PORT   = 2234

def pack_str(s):
    b = s.encode("utf-8", "replace")
    return struct.pack("<I", len(b)) + b

def pack_u8(n):    return struct.pack("B", n & 0xFF)
def pack_u32(n):   return struct.pack("<I", n & 0xFFFFFFFF)
def pack_bool(b):  return struct.pack("?", bool(b))

def unpack_str(buf, pos):
    n, = struct.unpack_from("<I", buf, pos); pos += 4
    s = bytes(buf[pos:pos+n])
    try:    return pos + n, s.decode("utf-8")
    except: return pos + n, s.decode("latin-1", "replace")

def unpack_u8(buf, pos):   return pos+1, buf[pos]
def unpack_u32(buf, pos):  return pos+4, struct.unpack_from("<I", buf, pos)[0]
def unpack_bool(buf, pos): return pos+1, bool(buf[pos])

def unpack_ip(buf, pos):
    return pos+4, socket.inet_ntoa(bytes(buf[pos:pos+4])[::-1])

def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk: return None
        buf += chunk
    return buf

def read_server_msg(sock):
    hdr = recv_exact(sock, 4)
    if not hdr: return None
    size, = struct.unpack("<I", hdr)
    if size < 4: return None
    if size > 4 * 1024 * 1024:
        # Пропускаем большие (RoomList, PrivilegedUsers и т.п.)
        remaining = size
        while remaining > 0:
            chunk = sock.recv(min(remaining, 65536))
            if not chunk: return None
            remaining -= len(chunk)
        return -1, memoryview(b"")
    body = recv_exact(sock, size)
    if not body: return None
    return struct.unpack_from("<I", body)[0], memoryview(body)[4:]

def read_peer_msg(sock):
    hdr = recv_exact(sock, 4)
    if not hdr: return None
    size, = struct.unpack_from("<I", hdr)
    if size < 4 or size > 32*1024*1024: return None
    body = recv_exact(sock, size)
    if not body: return None
    return struct.unpack_from("<I", body)[0], memoryview(body)[4:]

def send_peer_msg(sock, code, payload=b""):
    body = struct.pack("<I", code) + payload
    sock.sendall(struct.pack("<I", len(body)) + body)

# Peer init framing: uint32(len) + uint8(code) + payload
def make_pierce_firewall(token):
    """PierceFirewall: code=0, payload=uint32(token)"""
    payload = pack_u32(token)
    return struct.pack("<I", len(payload)+1) + pack_u8(0) + payload

def make_peer_init(username, conn_type):
    """PeerInit: code=1, payload=str(username)+str(conn_type)+uint32(token=0)"""
    payload = pack_str(username) + pack_str(conn_type) + pack_u32(0)
    return struct.pack("<I", len(payload)+1) + pack_u8(1) + payload

def read_peer_init_msg(sock):
    """Читает один peer init фрейм. Returns (code, data) or None."""
    hdr = recv_exact(sock, 4)
    if not hdr: return None
    size, = struct.unpack("<I", hdr)
    if size < 1 or size > 4096: return None
    body = recv_exact(sock, size)
    if not body: return None
    return body[0], body[1:]  # (uint8 code, rest)

# ── FileSearchResponse parser ──────────────────────────────────────────────────

def parse_file_size(buf, pos):
    if buf[pos + 7] == 255:
        size, = struct.unpack_from("<I", buf, pos)
        return pos + 8, size
    size, = struct.unpack_from("<Q", buf, pos)
    return pos + 8, size

def parse_file_attrs(buf, pos):
    pos, n = unpack_u32(buf, pos)
    attrs = {}
    for _ in range(n):
        pos, t = unpack_u32(buf, pos)
        pos, v = unpack_u32(buf, pos)
        attrs[t] = v
    return pos, attrs

def parse_search_response(raw):
    decomp = zlib.decompressobj()
    chunk = decomp.decompress(raw, 4)
    ulen, = struct.unpack_from("<I", chunk)
    chunk2 = decomp.decompress(decomp.unconsumed_tail, ulen + 4)
    username = chunk2[:ulen].decode("utf-8", "replace")
    token, = struct.unpack_from("<I", chunk2, ulen)
    rest = decomp.decompress(decomp.unconsumed_tail, 128*1024*1024)
    buf = memoryview(bytearray(chunk2[ulen+4:] + rest))
    pos = 0
    pos, freeulslots = unpack_bool(buf, pos)
    pos, ulspeed     = unpack_u32(buf, pos)
    pos, inqueue     = unpack_u32(buf, pos)
    if pos + 4 <= len(buf): pos, _ = unpack_u32(buf, pos)
    files = []
    if pos + 4 <= len(buf):
        pos, nfiles = unpack_u32(buf, pos)
        for _ in range(nfiles):
            if pos >= len(buf): break
            try:
                pos, _      = unpack_u8(buf, pos)
                pos, name   = unpack_str(buf, pos)
                pos, size   = parse_file_size(buf, pos)
                pos, extlen = unpack_u32(buf, pos)
                pos        += extlen
                pos, attrs  = parse_file_attrs(buf, pos)
                files.append((name.replace("/", "\\"), size, attrs))
            except Exception as e:
                log.debug(f"file entry: {e}"); break
    return username, token, freeulslots, ulspeed, inqueue, files


# ── SoulseekClient ─────────────────────────────────────────────────────────────

class SoulseekClient:

    def __init__(self):
        self.sock         = None
        self.username     = ""
        self.connected    = False
        self._token       = random.randint(100000, 9_999_999)
        self._lock        = threading.Lock()
        self._active      = {}
        self._intercept   = {}
        self._peer_server = None

    def _next_token(self):
        with self._lock:
            self._token = (self._token + 1) & 0xFFFFFFFF
            return self._token

    def _send(self, code, payload=b""):
        body = struct.pack("<I", code) + payload
        with self._lock:
            self.sock.sendall(struct.pack("<I", len(body)) + body)

    def login(self, username, password):
        self.username = username
        self._start_peer_listener()

        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.settimeout(15)
        try:
            self.sock.connect((SERVER_HOST, SERVER_PORT))
        except Exception as e:
            return {"ok": False, "error": str(e)}

        md5 = hashlib.md5((username + password).encode()).hexdigest()
        self._send(1, pack_str(username) + pack_str(password) + pack_u32(160) + pack_str(md5) + pack_u32(1))

        self.sock.settimeout(15)
        msg = read_server_msg(self.sock)
        if not msg: return {"ok": False, "error": "Нет ответа"}
        code, data = msg
        if code != 1: return {"ok": False, "error": f"Код {code}"}

        pos, ok = unpack_bool(data, 0)
        if not ok:
            pos, reason = unpack_str(data, pos)
            return {"ok": False, "error": reason}

        self.connected = True
        self.sock.settimeout(None)
        self._send(2, pack_u32(PEER_PORT))
        self._send(35, pack_u32(0) + pack_u32(0))
        threading.Thread(target=self._server_loop, daemon=True).start()
        log.info(f"Logged in as {username}")
        return {"ok": True}

    def _server_loop(self):
        log.info("Server reader running")
        while self.connected:
            try:
                result = read_server_msg(self.sock)
            except Exception as e:
                log.error(f"Server read: {e}"); break
            if result is None: break
            code, data = result
            if code == -1: continue  # skipped large msg

            if code in self._intercept:
                keep = []
                for pred, cb in self._intercept[code]:
                    if pred(data): cb(data)
                    else: keep.append((pred, cb))
                self._intercept[code] = keep

            if code == 18:
                self._on_connect_to_peer(data)
            
            # UserSearchResult (code 93) - результаты поиска от сервера
            if code == 93:
                self._handle_user_search_result(data)

        self.connected = False
        log.info("Server reader stopped")

    def _handle_user_search_result(self, data):
        """Обрабатывает UserSearchResult от сервера (code 93).
        Формат: username(str) + token(uint32) + compressed_search_response
        """
        try:
            pos, username = unpack_str(data, 0)
            pos, token = unpack_u32(data, pos)
            compressed_data = bytes(data[pos:])
            
            # Декомпрессия и парсинг результатов поиска
            decomp = zlib.decompressobj()
            chunk = decomp.decompress(compressed_data, 4)
            ulen, = struct.unpack_from("<I", chunk)
            chunk2 = decomp.decompress(decomp.unconsumed_tail, ulen + 4)
            rest = decomp.decompress(decomp.unconsumed_tail, 128*1024*1024)
            buf = memoryview(bytearray(chunk2[ulen+4:] + rest))
            
            pos = 0
            pos, freeulslots = unpack_bool(buf, pos)
            pos, ulspeed = unpack_u32(buf, pos)
            pos, inqueue = unpack_u32(buf, pos)
            if pos + 4 <= len(buf): 
                pos, _ = unpack_u32(buf, pos)  # unknown field
            
            files = []
            if pos + 4 <= len(buf):
                pos, nfiles = unpack_u32(buf, pos)
                for _ in range(nfiles):
                    if pos >= len(buf): 
                        break
                    try:
                        pos, _ = unpack_u8(buf, pos)
                        pos, name = unpack_str(buf, pos)
                        pos, size = parse_file_size(buf, pos)
                        pos, extlen = unpack_u32(buf, pos)
                        pos += extlen
                        pos, attrs = parse_file_attrs(buf, pos)
                        files.append((name.replace("/", "\\"), size, attrs))
                    except Exception as e:
                        log.debug(f"file entry parse error: {e}")
                        break
            
            # Добавляем результаты в активный токен
            if token not in self._active:
                log.debug(f"UserSearchResult: token {token} not active (from {username})")
                return
            
            results = self._active[token]
            added = 0
            for name, size, attrs in files:
                lower = name.lower()
                if any(lower.endswith(e) for e in (".mp3",".flac",".ogg",".m4a",".wav",".aac",".opus",".wma")):
                    results.append({
                        "username": username,
                        "filename": name,
                        "size": size,
                        "ext": lower.rsplit(".",1)[-1] if "." in lower else "",
                        "bitrate": attrs.get(0, 0),
                        "duration": attrs.get(1, 0),
                        "speed": ulspeed,
                        "slots": int(freeulslots),
                        "queue": inqueue,
                    })
                    added += 1
            if added:
                log.info(f"+{added} from {username} (server), total={len(results)}")
                
        except Exception as e:
            log.warning(f"UserSearchResult parse error: {e}")

    def _add_intercept(self, code, pred, cb):
        self._intercept.setdefault(code, []).append((pred, cb))

    def _on_connect_to_peer(self, data):
        try:
            pos, user      = unpack_str(data, 0)
            pos, conn_type = unpack_str(data, pos)
            pos, ip        = unpack_ip(data, pos)
            pos, port      = unpack_u32(data, pos)
            pos, token     = unpack_u32(data, pos)
        except Exception as e:
            log.debug(f"CTP parse: {e}"); return

        log.info(f"ConnectToPeer: {user} {ip}:{port} tok={token}")
        if conn_type == "P":
            threading.Thread(target=self._peer_outgoing, args=(user, ip, port, token), daemon=True).start()

    # ── Peer listener ──────────────────────────────────────────────────────────

    def _start_peer_listener(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("0.0.0.0", PEER_PORT)); s.listen(50)
            self._peer_server = s
            log.info(f"Peer listener :{PEER_PORT}")
        except Exception as e:
            log.error(f"Peer listener: {e}"); return
        threading.Thread(target=self._peer_accept_loop, daemon=True).start()

    def _peer_accept_loop(self):
        while True:
            try:
                conn, addr = self._peer_server.accept()
                threading.Thread(target=self._peer_incoming, args=(conn,), daemon=True).start()
            except Exception: break

    # ── Входящее соединение ────────────────────────────────────────────────────
    # Из ListenerHandler.cs: читаем первое сообщение, смотрим тип:
    #   PeerInit(1)     → прямое соединение, читаем peer messages
    #   PierceFirewall(0) → пир ответил на наш ConnectToPeer (он пришёл к нам!)

    def _peer_incoming(self, conn):
        conn.settimeout(15)
        try:
            init = read_peer_init_msg(conn)
            if not init: return
            code, body = init

            if code == 1:  # PeerInit — прямое входящее
                pos, peer_user = unpack_str(body, 0)
                pos, conn_type = unpack_str(body, pos)
                log.info(f"Incoming PeerInit from {peer_user} type={conn_type}")
                if conn_type == "P":
                    conn.settimeout(None)
                    self._peer_msg_loop(conn, peer_user)

            elif code == 0:  # PierceFirewall — пир пришёл к нам с нашим токеном
                # Это значит пир ответил на ConnectToPeer который МЫ когда-то слали серверу
                # (мы не шлём ConnectToPeer серверу в этом клиенте, но на всякий случай)
                token, = struct.unpack_from("<I", body)
                log.info(f"Incoming PierceFirewall tok={token}")
                # Посылаем PeerInit — мы инициатор
                conn.sendall(make_peer_init(self.username, "P"))
                conn.settimeout(None)
                self._peer_msg_loop(conn, "unknown")

        except Exception as e:
            log.debug(f"incoming: {e}")
        finally:
            try: conn.close()
            except: pass

    # ── Исходящее соединение (ConnectToPeer от сервера) ───────────────────────
    # Из Soulseek.NET PeerConnectionManager.cs строка 368:
    #   await connection.ConnectAsync()
    #   var request = new PierceFirewall(r.Token)
    #   await connection.WriteAsync(request.ToByteArray())
    #   ← И ВСЁ. Никакого PeerInit следом!
    #
    # После PierceFirewall пир регистрирует соединение и начинает слать messages.
    # Мы просто читаем peer messages.

    def _peer_outgoing(self, username, ip, port, pierce_token):
        peer = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        peer.settimeout(10)
        try:
            peer.connect((ip, port))
        except Exception as e:
            log.debug(f"out {username}: {e}"); return
        try:
            # Только PierceFirewall — НЕ PeerInit!
            peer.sendall(make_pierce_firewall(pierce_token))
            log.info(f"PierceFirewall → {username} tok={pierce_token}")
            # Сразу читаем peer messages
            peer.settimeout(None)
            self._peer_msg_loop(peer, username)
        except Exception as e:
            log.debug(f"out {username}: {e}")
        finally:
            try: peer.close()
            except: pass

    # ── Peer message loop ──────────────────────────────────────────────────────

    def _peer_msg_loop(self, conn, username):
        conn.settimeout(60)
        while True:
            msg = read_peer_msg(conn)
            if not msg: break
            code, data = msg
            log.debug(f"peer {username} code={code} len={len(data)}")
            if code == 9:
                log.info(f"PEER_MSG {username} code=9 len={len(data)}")
                self._handle_search_response(bytes(data), username)

    # ── FileSearchResponse ─────────────────────────────────────────────────────

    def _handle_search_response(self, raw, from_user="?"):
        try:
            username, token, freeulslots, ulspeed, inqueue, files = parse_search_response(raw)
        except Exception as e:
            log.warning(f"parse error from {from_user}: {e}"); return

        if token not in self._active:
            log.debug(f"token {token} not active (from {username})")
            return

        results = self._active[token]
        added = 0
        for name, size, attrs in files:
            lower = name.lower()
            if any(lower.endswith(e) for e in (".mp3",".flac",".ogg",".m4a",".wav",".aac",".opus",".wma")):
                results.append({
                    "username": username,
                    "filename": name,
                    "size":     size,
                    "ext":      lower.rsplit(".",1)[-1] if "." in lower else "",
                    "bitrate":  attrs.get(0, 0),
                    "duration": attrs.get(1, 0),
                    "speed":    ulspeed,
                    "slots":    int(freeulslots),
                    "queue":    inqueue,
                })
                added += 1
        if added:
            log.info(f"+{added} from {username}, total={len(results)}")

    # ── Search ─────────────────────────────────────────────────────────────────

    def search(self, query, timeout=12.0):
        token = self._next_token()
        results = []
        self._active[token] = results
        clean = " ".join(w for w in query.split() if w != "-")
        self._send(26, pack_u32(token) + pack_str(clean))
        log.info(f"Search '{clean}' token={token}")
        time.sleep(timeout)
        del self._active[token]
        log.info(f"Search done: {len(results)} results")
        return results

    # ── Download ───────────────────────────────────────────────────────────────

    def _get_peer_addr(self, username):
        event = threading.Event()
        box = [None]
        def pred(data):
            try: _, u = unpack_str(data, 0); return u == username
            except: return False
        def cb(data):
            try:
                pos, _ = unpack_str(data, 0)
                pos, ip = unpack_ip(data, pos)
                pos, p  = unpack_u32(data, pos)
                if p > 0: box[0] = (ip, p)
            except: pass
            finally: event.set()
        self._add_intercept(3, pred, cb)
        self._send(3, pack_str(username))
        event.wait(timeout=10)
        return box[0]

    def download_stream(self, username, filename, size):
        addr = self._get_peer_addr(username)
        if not addr: log.error(f"No addr for {username}"); return

        ip, port = addr
        p = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        p.settimeout(15)
        try: p.connect((ip, port))
        except Exception as e: log.error(f"P connect: {e}"); return

        try:
            # Прямое соединение: посылаем PeerInit
            p.sendall(make_peer_init(self.username, "P"))
            # Читаем ответный PeerInit
            hdr = recv_exact(p, 4)
            if hdr:
                sz, = struct.unpack("<I", hdr)
                if 1 <= sz <= 4096: recv_exact(p, sz)

            # QueueUpload (43)
            send_peer_msg(p, 43, pack_str(filename))

            # Ждём TransferRequest (40)
            transfer_token = None
            p.settimeout(30)
            for _ in range(30):
                try: msg = read_peer_msg(p)
                except socket.timeout: break
                if not msg: break
                code, data = msg
                if code == 40:
                    pos, _ = unpack_u32(data, 0)
                    pos, tr_tok = unpack_u32(data, pos)
                    transfer_token = tr_tok
                    send_peer_msg(p, 41, pack_u32(tr_tok) + pack_bool(True))
                    break
        finally:
            p.close()

        if transfer_token is None: log.error("No TransferRequest"); return

        f_event = threading.Event()
        f_box   = [None]
        def accept_f():
            try:
                self._peer_server.settimeout(30)
                conn, _ = self._peer_server.accept()
                f_box[0] = conn
            except Exception as e: log.error(f"F-accept: {e}")
            finally:
                self._peer_server.settimeout(None)
                f_event.set()
        threading.Thread(target=accept_f, daemon=True).start()
        f_event.wait(timeout=30)

        f = f_box[0]
        if not f: log.error("No F-conn"); return

        try:
            read_peer_init_msg(f)
            raw_tok = recv_exact(f, 4)
            if not raw_tok: return
            f.sendall(struct.pack("<Q", 0))
            f.settimeout(60)
            received = 0
            while received < size:
                chunk = f.recv(65536)
                if not chunk: break
                received += len(chunk)
                yield chunk
        except (BrokenPipeError, ConnectionResetError, GeneratorExit): pass
        finally:
            try: f.close()
            except: pass


client = SoulseekClient()
INDEX_HTML = Path(__file__).parent / "index.html"

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        p      = urllib.parse.urlparse(self.path)
        params = dict(urllib.parse.parse_qsl(p.query))
        if p.path in ("/", "/index.html"):
            try:
                data = INDEX_HTML.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers(); self.wfile.write(data)
            except FileNotFoundError: self.send_error(404)
        elif p.path == "/stream":
            user = params.get("user",""); fname = params.get("file",""); size = int(params.get("size","0"))
            if not user or not fname or not client.connected: self.send_error(400); return
            ext  = fname.rsplit(".",1)[-1].lower()
            mime = {"mp3":"audio/mpeg","flac":"audio/flac","ogg":"audio/ogg","m4a":"audio/mp4",
                    "wav":"audio/wav","aac":"audio/aac","opus":"audio/ogg","wma":"audio/x-ms-wma"}.get(ext,"application/octet-stream")
            self.send_response(200)
            self.send_header("Content-Type", mime)
            if size: self.send_header("Content-Length", str(size))
            self.send_header("Accept-Ranges","bytes"); self.send_header("Cache-Control","no-cache")
            self.end_headers()
            for chunk in client.download_stream(user, fname, size):
                try: self.wfile.write(chunk); self.wfile.flush()
                except: break
        else: self.send_error(404)

async def ws_handler(ws):
    async for raw in ws:
        try: msg = json.loads(raw)
        except: continue
        action = msg.get("action")
        if action == "login":
            user = msg.get("username","").strip(); pwd = msg.get("password","")
            if not user or not pwd:
                await ws.send(json.dumps({"type":"error","text":"Введи логин и пароль"})); continue
            result = await asyncio.get_event_loop().run_in_executor(None, lambda: client.login(user, pwd))
            if result["ok"]: await ws.send(json.dumps({"type":"login_ok","username":user}))
            else: await ws.send(json.dumps({"type":"error","text":result["error"]}))
        elif action == "search":
            query = msg.get("query","").strip()
            if not query or not client.connected:
                await ws.send(json.dumps({"type":"error","text":"Не подключён"})); continue
            await ws.send(json.dumps({"type":"searching","query":query}))
            results = await asyncio.get_event_loop().run_in_executor(None, lambda: client.search(query, timeout=12))
            results.sort(key=lambda r: (-(r["slots"]>0), -r["speed"]))
            await ws.send(json.dumps({"type":"results","results":results[:100]}))
        elif action == "ping":
            await ws.send(json.dumps({"type":"pong"}))

async def main():
    print(f"""
╔══════════════════════════════════════════╗
║   Soulseek Streaming PoC v8 — Backend   ║
╠══════════════════════════════════════════╣
║  Web UI  →  http://localhost:{WEB_PORT}        ║
║  WS      →  ws://localhost:{WS_PORT}          ║
║  Peers   →  :{PEER_PORT}                       ║
╚══════════════════════════════════════════╝
Handshake: только PierceFirewall (без PeerInit после него)
""")
    httpd = HTTPServer(("0.0.0.0", WEB_PORT), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    async with websockets.serve(ws_handler, "0.0.0.0", WS_PORT):
        await asyncio.Future()

if __name__ == "__main__":
    try: asyncio.run(main())
    except KeyboardInterrupt: print("\nОстановлено.")
