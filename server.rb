#!/usr/bin/env ruby
# frozen_string_literal: true

# ==============================================================================
# Gia Phả — Local Ruby Backend Server (Zero external gems required)
# - Persists family tree data to ./data/giapha.json (atomic write + mutex)
# - Real server-side auth (PBKDF2-SHA-256, 100,000 iterations + random salt)
# - HttpOnly; SameSite=Strict opaque sessions stored hashed in ./data/sessions.json
# - Per-IP login rate limiting (5 failures -> 30s lockout)
# - CSRF Origin/Host check on mutating API endpoints
# - Blocks static access to /data/, server.rb, and dotfiles
# ==============================================================================

require 'socket'
require 'json'
require 'openssl'
require 'securerandom'
require 'fileutils'
require 'time'
require 'uri'

ROOT_DIR      = File.expand_path(__dir__)
DATA_DIR      = File.join(ROOT_DIR, 'data')
DATA_FILE     = File.join(DATA_DIR, 'giapha.json')
AUTH_FILE     = File.join(DATA_DIR, 'auth.json')
SESSIONS_FILE = File.join(DATA_DIR, 'sessions.json')

HOST               = ENV.fetch('GIAPHA_HOST', '127.0.0.1')
PORT               = Integer(ENV.fetch('GIAPHA_PORT', '4173'))
SESSION_COOKIE     = 'gp_sid'
PBKDF2_ITERS       = 100_000
MAX_BODY_BYTES     = 10 * 1024 * 1024 # 10 MB (for embedded resized portraits)
MAX_LOGIN_ATTEMPTS = 5
LOCKOUT_SECONDS    = 30
SESSION_TTL_SHORT  = 8 * 60 * 60        # 8 hours
SESSION_TTL_LONG   = 7 * 24 * 60 * 60   # 7 days

ALLOWED_STATIC_EXTS = {
  '.html' => 'text/html; charset=utf-8',
  '.css'  => 'text/css; charset=utf-8',
  '.js'   => 'application/javascript; charset=utf-8',
  '.svg'  => 'image/svg+xml',
  '.png'  => 'image/png',
  '.jpg'  => 'image/jpeg',
  '.jpeg' => 'image/jpeg',
  '.webp' => 'image/webp',
  '.ico'  => 'image/x-icon'
}.freeze

ALLOWED_STATIC_FILES = %w[
  index.html
  styles.css
  app.js
  lunar.js
  kinship.js
  sample-data.js
  i18n.js
].freeze

MUTEX = Mutex.new
$lockouts = {} # ip => { attempts: Integer, locked_until: Float }

FileUtils.mkdir_p(DATA_DIR)
File.chmod(0o700, DATA_DIR) rescue nil

# ==================== LOW-LEVEL UTILITIES ====================
def atomic_write_json(path, obj, mode = 0o600)
  tmp = "#{path}.tmp.#{Process.pid}.#{SecureRandom.hex(4)}"
  File.binwrite(tmp, JSON.pretty_generate(obj))
  File.chmod(mode, tmp) rescue nil
  File.rename(tmp, path)
end

def read_json_file(path, fallback = nil)
  return fallback unless File.file?(path)
  JSON.parse(File.binread(path))
rescue JSON::ParserError
  fallback
end

def secure_compare(a, b)
  sa = a.to_s.b
  sb = b.to_s.b
  return false if sa.bytesize != sb.bytesize
  if OpenSSL.respond_to?(:fixed_length_secure_compare)
    OpenSSL.fixed_length_secure_compare(sa, sb)
  else
    diff = 0
    sa.bytes.zip(sb.bytes) { |x, y| diff |= (x ^ y) }
    diff == 0
  end
end

def sha256_hex(str)
  OpenSSL::Digest::SHA256.hexdigest(str.to_s)
end

def pbkdf2_hash(password, salt, iterations = PBKDF2_ITERS)
  OpenSSL::PKCS5.pbkdf2_hmac(password.to_s, salt.to_s, iterations, 32, 'sha256').unpack1('H*')
end

def validate_username(username)
  u = username.to_s.strip
  return 'Tên đăng nhập tối thiểu 3 ký tự và không chứa khoảng trắng.' if u.length < 3 || u.match?(/\s/)
  return 'Tên đăng nhập tối đa 40 ký tự.' if u.length > 40
  nil
end

def validate_password(password)
  p = password.to_s
  return 'Mật khẩu phải có tối thiểu 8 ký tự.' if p.length < 8
  return 'Mật khẩu cần có cả chữ cái và chữ số.' unless p.match?(/[A-Za-z]/) && p.match?(/\d/)
  return 'Mật khẩu tối đa 128 ký tự.' if p.length > 128
  nil
end

def validate_giapha_payload(data)
  return 'Dữ liệu phải là đối tượng JSON.' unless data.is_a?(Hash)
  return 'Thiếu thông tin dòng họ (clan).' unless data['clan'].is_a?(Hash)
  return 'Danh sách thành viên (members) không hợp lệ.' unless data['members'].is_a?(Array)
  events = data['events']
  return 'Danh sách sự kiện (events) không hợp lệ.' unless events.nil? || events.is_a?(Array)
  nil
end

# ==================== AUTH & SESSIONS ====================
def load_auth
  read_json_file(AUTH_FILE, nil)
end

def load_sessions
  raw = read_json_file(SESSIONS_FILE, {})
  return {} unless raw.is_a?(Hash)
  now = Time.now.to_i
  raw.select { |_k, v| v.is_a?(Hash) && v['expiresAt'].to_i > now }
end

def save_sessions(sessions)
  atomic_write_json(SESSIONS_FILE, sessions, 0o600)
end

def create_session_locked(username, remember)
  sessions = load_sessions
  token = SecureRandom.hex(32)
  token_hash = sha256_hex(token)
  ttl = remember ? SESSION_TTL_LONG : SESSION_TTL_SHORT
  expires_at = Time.now.to_i + ttl
  sessions[token_hash] = {
    'username'   => username,
    'createdAt'  => Time.now.to_i,
    'expiresAt'  => expires_at,
    'remember'   => !!remember
  }
  save_sessions(sessions)
  [token, expires_at, ttl]
end

def get_session_from_cookie_locked(cookies)
  token = cookies[SESSION_COOKIE]
  return nil if token.nil? || token.empty?
  token_hash = sha256_hex(token)
  sessions = load_sessions
  sess = sessions[token_hash]
  return nil unless sess
  { token_hash: token_hash, data: sess }
end

def revoke_session_locked(token_hash)
  sessions = load_sessions
  sessions.delete(token_hash)
  save_sessions(sessions)
end

def revoke_all_sessions_except_locked(keep_hash)
  sessions = load_sessions
  sessions.select! { |k, _v| k == keep_hash }
  save_sessions(sessions)
end

def lockout_remaining_locked(ip)
  info = $lockouts[ip]
  return 0 unless info && info[:locked_until]
  rem = (info[:locked_until] - Time.now.to_f).ceil
  rem > 0 ? rem : 0
end

def record_failed_login_locked(ip)
  info = ($lockouts[ip] ||= { attempts: 0, locked_until: 0.0 })
  info[:attempts] += 1
  if info[:attempts] >= MAX_LOGIN_ATTEMPTS
    info[:attempts] = 0
    info[:locked_until] = Time.now.to_f + LOCKOUT_SECONDS
    return LOCKOUT_SECONDS
  end
  0
end

def clear_lockout_locked(ip)
  $lockouts.delete(ip)
end

# ==================== HTTP HELPERS ====================
def parse_cookies(header_val)
  cookies = {}
  return cookies unless header_val
  header_val.split(';').each do |pair|
    k, v = pair.strip.split('=', 2)
    cookies[k] = v if k && v
  end
  cookies
end

def cookie_header(token, max_age)
  "#{SESSION_COOKIE}=#{token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=#{max_age}"
end

def clear_cookie_header
  "#{SESSION_COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
end

def same_origin_ok?(headers)
  origin = headers['origin']
  return true if origin.nil? || origin.empty? # non-browser curl/same-origin GET
  host = headers['host'].to_s
  begin
    uri = URI.parse(origin)
    origin_host = uri.port && ![80, 443].include?(uri.port) ? "#{uri.host}:#{uri.port}" : uri.host
    # Accept exact host match (including 127.0.0.1 vs localhost matching same port)
    return true if origin_host.to_s.casecmp(host) == 0
    req_host_only = host.split(':').first
    req_port = host.split(':')[1]
    uri_port = uri.port ? uri.port.to_s : nil
    local_pair = %w[127.0.0.1 localhost].include?(uri.host) && %w[127.0.0.1 localhost].include?(req_host_only)
    return true if local_pair && uri_port == req_port
    false
  rescue URI::InvalidURIError
    false
  end
end

def send_response(sock, status_code, status_text, body_bytes, content_type, extra_headers = [], head_only = false)
  lines = [
    "HTTP/1.1 #{status_code} #{status_text}",
    "Content-Type: #{content_type}",
    "Content-Length: #{body_bytes.bytesize}",
    'X-Content-Type-Options: nosniff',
    'X-Frame-Options: DENY',
    'Referrer-Policy: same-origin',
    'Connection: close'
  ]
  extra_headers.each { |h| lines << h }
  sock.write(lines.join("\r\n") + "\r\n\r\n")
  sock.write(body_bytes) unless head_only
end

def send_json(sock, status_code, status_text, payload, extra_headers = [], head_only = false)
  body = JSON.generate(payload).b
  headers = ['Cache-Control: no-store'] + extra_headers
  send_response(sock, status_code, status_text, body, 'application/json; charset=utf-8', headers, head_only)
end

def read_request(sock)
  req_line = sock.gets
  return nil unless req_line
  method, raw_target, _version = req_line.strip.split(' ', 3)
  return nil unless method && raw_target

  headers = {}
  header_bytes = 0
  while (line = sock.gets)
    break if line == "\r\n" || line == "\n"
    header_bytes += line.bytesize
    return :too_large if header_bytes > 32_768
    idx = line.index(':')
    next unless idx
    key = line[0...idx].strip.downcase
    val = line[(idx + 1)..-1].strip
    headers[key] = headers.key?(key) ? "#{headers[key]}; #{val}" : val
  end

  body = ''.b
  content_len = headers['content-length']&.to_i || 0
  return :too_large if content_len > MAX_BODY_BYTES || content_len < 0
  if content_len > 0
    while body.bytesize < content_len
      chunk = sock.read(content_len - body.bytesize)
      break unless chunk
      body << chunk
    end
  end

  { method: method.upcase, path: raw_target.split('?', 2)[0], headers: headers, body: body }
end

def parse_json_body(req)
  return nil if req[:body].empty?
  JSON.parse(req[:body].force_encoding('UTF-8'))
rescue JSON::ParserError
  :invalid
end

# ==================== API ROUTER ====================
def handle_api(sock, req, client_ip)
  method = req[:method]
  path = req[:path]
  cookies = parse_cookies(req[:headers]['cookie'])
  head_only = (method == 'HEAD')

  # CSRF protection on state-changing requests
  if %w[POST PUT PATCH DELETE].include?(method) && !same_origin_ok?(req[:headers])
    return send_json(sock, 403, 'Forbidden', { error: 'Origin không hợp lệ (chặn CSRF).' })
  end

  case [method, path]
  when ['GET', '/api/auth/status'], ['HEAD', '/api/auth/status']
    MUTEX.synchronize do
      auth = load_auth
      sess = get_session_from_cookie_locked(cookies)
      payload = {
        configured: !auth.nil?,
        authenticated: !sess.nil?,
        username: sess ? sess[:data]['username'] : nil,
        expiresAt: sess ? sess[:data]['expiresAt'] * 1000 : nil
      }
      send_json(sock, 200, 'OK', payload, [], head_only)
    end

  when ['POST', '/api/auth/setup']
    body = parse_json_body(req)
    return send_json(sock, 400, 'Bad Request', { error: 'JSON không hợp lệ.' }) if body.nil? || body == :invalid

    username = body['username'].to_s.strip
    password = body['password'].to_s
    if (err = validate_username(username))
      return send_json(sock, 400, 'Bad Request', { error: err })
    end
    if (err = validate_password(password))
      return send_json(sock, 400, 'Bad Request', { error: err })
    end

    MUTEX.synchronize do
      if load_auth
        return send_json(sock, 403, 'Forbidden', { error: 'Tài khoản quản trị đã được thiết lập.' })
      end
      salt = SecureRandom.hex(24)
      hash = pbkdf2_hash(password, salt, PBKDF2_ITERS)
      atomic_write_json(AUTH_FILE, {
        'username'   => username,
        'salt'       => salt,
        'hash'       => hash,
        'iterations' => PBKDF2_ITERS,
        'updatedAt'  => Time.now.iso8601
      }, 0o600)
      clear_lockout_locked(client_ip)
      token, expires_at, ttl = create_session_locked(username, false)
      send_json(
        sock, 200, 'OK',
        { ok: true, username: username, expiresAt: expires_at * 1000 },
        ["Set-Cookie: #{cookie_header(token, ttl)}"]
      )
    end

  when ['POST', '/api/auth/login']
    body = parse_json_body(req)
    return send_json(sock, 400, 'Bad Request', { error: 'JSON không hợp lệ.' }) if body.nil? || body == :invalid

    username = body['username'].to_s.strip
    password = body['password'].to_s
    remember = !!body['remember']

    MUTEX.synchronize do
      auth = load_auth
      unless auth
        return send_json(sock, 409, 'Conflict', { error: 'Chưa thiết lập tài khoản quản trị.' })
      end

      rem = lockout_remaining_locked(client_ip)
      if rem > 0
        return send_json(sock, 429, 'Too Many Requests', {
          error: "Quá nhiều lần thử sai. Vui lòng thử lại sau #{rem} giây.",
          retryAfter: rem
        })
      end

      iters = (auth['iterations'] || PBKDF2_ITERS).to_i
      computed = pbkdf2_hash(password, auth['salt'], iters)
      user_ok = secure_compare(username, auth['username'])
      pass_ok = secure_compare(computed, auth['hash'])

      unless user_ok && pass_ok
        locked_for = record_failed_login_locked(client_ip)
        if locked_for > 0
          return send_json(sock, 429, 'Too Many Requests', {
            error: "Quá #{MAX_LOGIN_ATTEMPTS} lần thử sai. Tạm khóa #{locked_for} giây.",
            retryAfter: locked_for
          })
        end
        attempts_left = MAX_LOGIN_ATTEMPTS - ($lockouts[client_ip]&.dig(:attempts) || 0)
        return send_json(sock, 401, 'Unauthorized', {
          error: "Tên đăng nhập hoặc mật khẩu không đúng (còn #{attempts_left} lần thử).",
          attemptsLeft: attempts_left
        })
      end

      clear_lockout_locked(client_ip)
      token, expires_at, ttl = create_session_locked(auth['username'], remember)
      send_json(
        sock, 200, 'OK',
        { ok: true, username: auth['username'], expiresAt: expires_at * 1000 },
        ["Set-Cookie: #{cookie_header(token, ttl)}"]
      )
    end

  when ['POST', '/api/auth/logout']
    MUTEX.synchronize do
      sess = get_session_from_cookie_locked(cookies)
      revoke_session_locked(sess[:token_hash]) if sess
    end
    send_json(sock, 200, 'OK', { ok: true }, ["Set-Cookie: #{clear_cookie_header}"])

  when ['POST', '/api/auth/change-password']
    body = parse_json_body(req)
    return send_json(sock, 400, 'Bad Request', { error: 'JSON không hợp lệ.' }) if body.nil? || body == :invalid

    new_user = body['newUsername'].to_s.strip
    old_pass = body['oldPassword'].to_s
    new_pass = body['newPassword'].to_s

    MUTEX.synchronize do
      sess = get_session_from_cookie_locked(cookies)
      return send_json(sock, 401, 'Unauthorized', { error: 'Vui lòng đăng nhập lại.' }) unless sess

      auth = load_auth
      return send_json(sock, 404, 'Not Found', { error: 'Không tìm thấy tài khoản.' }) unless auth

      new_user = auth['username'] if new_user.empty?
      if (err = validate_username(new_user))
        return send_json(sock, 400, 'Bad Request', { error: err })
      end

      iters = (auth['iterations'] || PBKDF2_ITERS).to_i
      unless secure_compare(pbkdf2_hash(old_pass, auth['salt'], iters), auth['hash'])
        return send_json(sock, 403, 'Forbidden', { error: 'Mật khẩu hiện tại không đúng.' })
      end

      if (err = validate_password(new_pass))
        return send_json(sock, 400, 'Bad Request', { error: err })
      end
      if new_pass == old_pass
        return send_json(sock, 400, 'Bad Request', { error: 'Mật khẩu mới phải khác mật khẩu hiện tại.' })
      end

      new_salt = SecureRandom.hex(24)
      new_hash = pbkdf2_hash(new_pass, new_salt, PBKDF2_ITERS)
      atomic_write_json(AUTH_FILE, {
        'username'   => new_user,
        'salt'       => new_salt,
        'hash'       => new_hash,
        'iterations' => PBKDF2_ITERS,
        'updatedAt'  => Time.now.iso8601
      }, 0o600)

      # Revoke all old sessions and issue a fresh session token
      revoke_all_sessions_except_locked(nil)
      token, expires_at, ttl = create_session_locked(new_user, !!sess[:data]['remember'])
      send_json(
        sock, 200, 'OK',
        { ok: true, username: new_user, expiresAt: expires_at * 1000 },
        ["Set-Cookie: #{cookie_header(token, ttl)}"]
      )
    end

  when ['GET', '/api/data'], ['HEAD', '/api/data']
    MUTEX.synchronize do
      if File.file?(DATA_FILE)
        data = read_json_file(DATA_FILE, nil)
        if data
          return send_json(sock, 200, 'OK', { exists: true, data: data, updatedAt: File.mtime(DATA_FILE).iso8601 }, [], head_only)
        end
      end
      send_json(sock, 200, 'OK', { exists: false, data: nil }, [], head_only)
    end

  when ['PUT', '/api/data']
    body = parse_json_body(req)
    return send_json(sock, 400, 'Bad Request', { error: 'JSON không hợp lệ.' }) if body.nil? || body == :invalid

    MUTEX.synchronize do
      sess = get_session_from_cookie_locked(cookies)
      unless sess
        return send_json(sock, 401, 'Unauthorized', { error: 'Phiên đăng nhập không hợp lệ hoặc đã hết hạn. Vui lòng đăng nhập để lưu thay đổi.' })
      end

      payload = body.key?('data') ? body['data'] : body
      if (err = validate_giapha_payload(payload))
        return send_json(sock, 400, 'Bad Request', { error: err })
      end

      normalized = {
        'clan'      => payload['clan'],
        'members'   => payload['members'],
        'events'    => payload['events'] || [],
        'updatedAt' => Time.now.iso8601,
        'updatedBy' => sess[:data]['username']
      }
      atomic_write_json(DATA_FILE, normalized, 0o644)
      send_json(sock, 200, 'OK', { ok: true, updatedAt: normalized['updatedAt'], updatedBy: normalized['updatedBy'] })
    end

  else
    send_json(sock, 404, 'Not Found', { error: 'API endpoint không tồn tại.' })
  end
end

# ==================== STATIC FILE HANDLER ====================
def handle_static(sock, req)
  method = req[:method]
  unless %w[GET HEAD].include?(method)
    return send_json(sock, 405, 'Method Not Allowed', { error: 'Method not allowed' })
  end

  raw_path = req[:path]
  decoded = URI.decode_www_form_component(raw_path) rescue raw_path
  rel = decoded.sub(%r{\A/+}, '')
  rel = 'index.html' if rel.empty?

  # Strict whitelist: only serve public frontend assets in root directory
  unless ALLOWED_STATIC_FILES.include?(rel)
    body = 'Not Found'.b
    return send_response(sock, 404, 'Not Found', body, 'text/plain; charset=utf-8', ['Cache-Control: no-store'], method == 'HEAD')
  end

  file_path = File.expand_path(File.join(ROOT_DIR, rel))
  unless File.dirname(file_path) == ROOT_DIR && File.file?(file_path)
    body = 'Not Found'.b
    return send_response(sock, 404, 'Not Found', body, 'text/plain; charset=utf-8', ['Cache-Control: no-store'], method == 'HEAD')
  end

  ext = File.extname(file_path).downcase
  ctype = ALLOWED_STATIC_EXTS[ext] || 'application/octet-stream'
  body = File.binread(file_path)
  send_response(sock, 200, 'OK', body, ctype, ['Cache-Control: no-store'], method == 'HEAD')
end

# ==================== BOOT SERVER ====================
server = TCPServer.new(HOST, PORT)
$stdout.sync = true
puts "Gia Phả server listening on http://#{HOST}:#{PORT}"
puts "Data file: #{DATA_FILE}"
puts "Auth configured: #{File.file?(AUTH_FILE) ? 'YES' : 'NO (first-time setup required)'}"

trap('INT') { server.close rescue nil; exit 0 }
trap('TERM') { server.close rescue nil; exit 0 }

loop do
  client = server.accept
  Thread.new(client) do |sock|
    begin
      peer_ip = sock.peeraddr[3] rescue 'unknown'
      req = read_request(sock)
      next unless req
      if req == :too_large
        send_json(sock, 413, 'Payload Too Large', { error: 'Dữ liệu gửi lên quá lớn (tối đa 10 MB).' })
        next
      end

      if req[:path].start_with?('/api/')
        handle_api(sock, req, peer_ip)
      else
        handle_static(sock, req)
      end
    rescue => e
      $stderr.puts "[#{Time.now.iso8601}] Server error: #{e.class}: #{e.message}"
      begin
        send_json(sock, 500, 'Internal Server Error', { error: 'Lỗi máy chủ nội bộ.' })
      rescue StandardError
        # ignore socket write error
      end
    ensure
      sock.close rescue nil
    end
  end
end
