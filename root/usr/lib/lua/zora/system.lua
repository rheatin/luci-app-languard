-- zora/system.lua — 备份与恢复
--
-- 这是唯一知道"哪些文件值得带走"的地方。清单由调用方注入,
-- 模块自己不认识任何具体状态文件。

local jsonc = require "luci.jsonc"
local fs = require "nixio.fs"
local nixio = require "nixio"
local jsonm = require "zora.json"
local netm = require "zora.net"
local domm = require "zora.domains"
local ntfm = require "zora.notify"

local M = {}

local cfg = {}          -- { files = {...}, state_dir, notify_file, deps = {...} }

local UPDATE_CHECK_CACHE = "/tmp/zora-update-check.json"
local UPDATE_STATUS_FILE = "/tmp/zora-update-status.json"
local UPDATE_LOCK_FILE = "/tmp/zora-update.lock"
local UPDATE_LOG_FILE = "/tmp/zora-update.log"
local UPDATE_BIN = "/usr/sbin/zora-update"
local UPDATE_TTL = 900
local GITHUB_RELEASE_API = "https://api.github.com/repos/rheatin/zora/releases/latest"
local GITHUB_RELEASE_WEB = "https://github.com/rheatin/zora/releases/latest"

local VALID_DSCP = {
	cs5 = true, ef = true, cs4 = true, af41 = true,
	cs0 = true, af11 = true, cs2 = true, cs1 = true,
}

function M.setup(opts)
	cfg = opts or {}
end

local function trim(s)
	return (tostring(s or ""):gsub("^%s+", ""):gsub("%s+$", ""))
end

local function read_file(path)
	if cfg.deps and cfg.deps.read_all then
		return cfg.deps.read_all(path)
	end
	local f = io.open(path, "r")
	if not f then return nil end
	local raw = f:read("*a")
	f:close()
	return raw
end

local function load_json(path, shape)
	if cfg.deps and cfg.deps.load_json_map then
		return cfg.deps.load_json_map(path, shape)
	end
	return jsonm.load(path, shape)
end

local function save_json(path, tbl)
	if cfg.deps and cfg.deps.save_json_map then
		return cfg.deps.save_json_map(path, tbl)
	end
	return jsonm.save(path, tbl)
end

local function err(msg) return { success = false, running = true, error = msg } end
local function ok(t)
	t = t or {}
	t.success = true
	t.running = true
	return t
end

local function mask_notify_payload(ntf)
	if type(ntf) ~= "table" or type(ntf.channels) ~= "table" then return end
	for _, c in ipairs(ntf.channels) do
		if type(c) == "table" then
			if c.token and c.token ~= "" then c.token = "***" end
			if c.url and c.url ~= "" then c.url = ntfm.mask_url(c.url, c.type) end
		end
	end
end

function M.exportconfig()
	local d = cfg.deps
	local out = { success = true, running = true, version = 1, data = {} }
	for key, path in pairs(cfg.files or {}) do
		local raw = d.read_all(path)
		if raw then
			local p = jsonc.parse(raw)
			if type(p) == "table" then out.data[key] = p end
		end
	end
	mask_notify_payload(out.data.notify)
	return out
end

function M.exportfile()
	return err("exportfile is disabled for security; use exportconfig over authenticated ubus")
end

local function validate_import_data(data, d)
	local norm_mac = d.normalize_mac or netm.normalize_mac
	local norm_ip = d.normalize_ip or netm.normalize_ip
	local is_dom = d.is_domain_token or domm.is_token

	if type(data.blocked) == "table" then
		local clean = {}
		for mac, meta in pairs(data.blocked) do
			local nm = norm_mac(mac)
			if not nm or type(meta) ~= "table" then
				return false, "invalid entry in blocked"
			end
			clean[nm] = meta
		end
		data.blocked = clean
	elseif data.blocked ~= nil then
		return false, "invalid blocked table"
	end

	if type(data.blocked_ips) == "table" then
		local clean = {}
		for ip, meta in pairs(data.blocked_ips) do
			local ni = norm_ip(ip)
			if not ni or type(meta) ~= "table" then
				return false, "invalid entry in blocked_ips"
			end
			clean[ni] = meta
		end
		data.blocked_ips = clean
	elseif data.blocked_ips ~= nil then
		return false, "invalid blocked_ips table"
	end

	if type(data.ports) == "table" then
		if data.ports.rules ~= nil and type(data.ports.rules) ~= "table" then
			return false, "invalid ports rules"
		end
		for _, r in ipairs(data.ports.rules or {}) do
			if type(r) ~= "table" then return false, "invalid port rule" end
			local nm = norm_mac(r.mac)
			if not nm then return false, "invalid MAC in ports" end
			r.mac = nm
			if r.proto ~= "tcp" and r.proto ~= "udp" then
				return false, "invalid proto in ports"
			end
			local pn = tonumber(r.port)
			if not pn or pn ~= math.floor(pn) or pn < 1 or pn > 65535 then
				return false, "invalid port number in ports"
			end
			r.port = pn
		end
	elseif data.ports ~= nil then
		return false, "invalid ports table"
	end

	if type(data.app_qos) == "table" then
		if data.app_qos.rules ~= nil and type(data.app_qos.rules) ~= "table" then
			return false, "invalid app_qos rules"
		end
		for _, r in ipairs(data.app_qos.rules or {}) do
			if type(r) ~= "table" then return false, "invalid app_qos rule" end
			if r.ip ~= nil and r.ip ~= "" then
				local ni = norm_ip(r.ip)
				if not ni then return false, "invalid IP in app_qos" end
				r.ip = ni
			end
			if r.app ~= nil and r.app ~= "" then
				if type(r.app) ~= "string" or #r.app > 64 or r.app:find('["\r\n;{}]') then
					return false, "invalid app name in app_qos"
				end
			end
			if r.action ~= "block" and r.dscp ~= nil and r.dscp ~= "" then
				if not VALID_DSCP[r.dscp] then
					return false, "invalid dscp in app_qos"
				end
			end
		end
	elseif data.app_qos ~= nil then
		return false, "invalid app_qos table"
	end

	if type(data.domains) == "table" then
		if data.domains.names ~= nil and type(data.domains.names) ~= "table" then
			return false, "invalid domains names"
		end
		local clean = {}
		for dom, meta in pairs(data.domains.names or {}) do
			if type(dom) ~= "string" or type(meta) ~= "table" then
				return false, "invalid entry in domains"
			end
			local dl = dom:lower()
			if not is_dom(dl) then
				return false, "invalid domain token in domains"
			end
			clean[dl] = meta
		end
		if data.domains.names ~= nil then data.domains.names = clean end
	elseif data.domains ~= nil then
		return false, "invalid domains table"
	end

	return true
end

function M.importconfig(payload)
	local d = cfg.deps
	local p = payload
	if type(p) == "string" then
		local ok_, parsed = pcall(jsonc.parse, p)
		if not ok_ or type(parsed) ~= "table" then return err("invalid JSON") end
		p = parsed
	end
	if type(p) ~= "table" or type(p.data) ~= "table" then return err("missing data") end

	local vok, vwhy = validate_import_data(p.data, d)
	if not vok then return err(vwhy) end

	-- 导出的令牌与敏感 URL 段是打码的,恢复时用现有的顶替
	local cur = p.data.notify
	if type(cur) == "table" and type(cur.channels) == "table" then
		local live = d.load_json_map(cfg.notify_file, function() return { channels = {} } end)
		local byid = {}
		for _, c in ipairs(live.channels or {}) do byid[tostring(c.id)] = c end
		for _, c in ipairs(cur.channels) do
			if type(c) == "table" then
				local o = byid[tostring(c.id)]
				if c.token == "***" then
					c.token = (o and o.token) or nil
				end
				if type(c.url) == "string" and c.url:find("***", 1, true) then
					c.url = (o and o.url) or nil
				end
			end
		end
	end

	local state_path = (cfg.files or {}).blocked
	local ipstate_path = (cfg.files or {}).blocked_ips
	local lk1, lk2
	if state_path then
		lk1 = d.lock_acquire(state_path, 10)
		if not lk1 then return err("busy: state is locked") end
	end
	if ipstate_path and ipstate_path ~= state_path then
		lk2 = d.lock_acquire(ipstate_path, 10)
		if not lk2 then
			if lk1 then d.lock_release(lk1) end
			return err("busy: ipstate is locked")
		end
	end

	local n = 0
	for key, path in pairs(cfg.files or {}) do
		local v = p.data[key]
		if type(v) == "table" and d.save_json_map(path, v) then n = n + 1 end
	end
	if lk2 then d.lock_release(lk2) end
	if lk1 then d.lock_release(lk1) end

	d.render_rules(d.load_state())
	d.reload_firewall()
	if d.apply_domains then pcall(d.apply_domains) end
	if d.apply_qos then pcall(d.apply_qos) end
	return ok({ imported = n })
end

-- 恢复走上传路径:落在 /etc/zora/uploads 下,这里读取并导入
function M.importfile(name)
	name = tostring(name or "zora-backup.json")
	if not name:match("^[%w%._-]+%.json$") then return err("bad file name") end
	local sdir = cfg.state_dir or "/etc/zora"
	local path = sdir .. "/uploads/" .. name
	local raw = cfg.deps.read_all(path)
	if not raw or raw == "" then return err("upload not found") end
	local r = M.importconfig(raw)
	fs.unlink(path)
	return r
end

-- ---- version & hot update ----------------------------------------------
local function parse_semver(v)
	if type(v) ~= "string" then return nil end
	local s = trim(v)
	local maj, min, pat = s:match("^[vV]?(%d+)%.(%d+)%.(%d+)$")
	if not maj then
		maj, min, pat = s:match("^[vV]?(%d+)%.(%d+)%.(%d+)")
	end
	if not maj then return nil end
	return tonumber(maj), tonumber(min), tonumber(pat)
end

function M.compare_semver(a, b)
	local a1, a2, a3 = parse_semver(a)
	local b1, b2, b3 = parse_semver(b)
	if not a1 or not b1 then
		local sa = trim(tostring(a or "")):gsub("^[vV]", "")
		local sb = trim(tostring(b or "")):gsub("^[vV]", "")
		if sa < sb then return -1 elseif sa > sb then return 1 else return 0 end
	end
	if a1 ~= b1 then return a1 < b1 and -1 or 1 end
	if a2 ~= b2 then return a2 < b2 and -1 or 1 end
	if a3 ~= b3 then return a3 < b3 and -1 or 1 end
	return 0
end

function M.current_version()
	local vfile = cfg.version_file or "/etc/zora/version"
	local raw = read_file(vfile)
	if type(raw) == "string" then
		local v = trim(raw)
		if v ~= "" then return v end
	end
	local okv, modv = pcall(require, "zora.version")
	if okv and type(modv) == "string" then
		local v = trim(modv)
		if v ~= "" then return v end
	end
	return "3.1.0"
end

local function utf8_trunc(s, maxb)
	if type(s) ~= "string" then return "" end
	if #s <= maxb then return s end
	local n = maxb
	while n > 0 do
		local b = s:byte(n)
		if b < 128 then
			break
		elseif b >= 192 then
			n = n - 1
			break
		end
		n = n - 1
	end
	if n < 0 then n = 0 end
	return s:sub(1, n)
end

function M.updatecheck(force)
	local cur = M.current_version()
	local now = os.time()
	local cache_path = cfg.update_check_cache or UPDATE_CHECK_CACHE
	local is_force = (force == true or force == 1 or force == "1" or force == "true")

	if not is_force then
		local cached = load_json(cache_path, function() return nil end)
		if type(cached) == "table" and tonumber(cached.checked_at)
			and (now - tonumber(cached.checked_at)) < UPDATE_TTL
			and cached.status ~= "offline" then
			cached.current = cur
			if cached.status == "no_release" then
				cached.latest = cur
				cached.has_update = false
			else
				local tu = type(cached.tarball_url) == "string" and cached.tarball_url or ""
				local su = type(cached.sha_url) == "string" and cached.sha_url or ""
				cached.has_update = (M.compare_semver(cur, cached.latest) < 0)
					and (tu ~= "") and (su ~= "")
				cached.status = cached.has_update and "update_available" or "up_to_date"
			end
			cached.cached = true
			cached.success = true
			cached.running = true
			return cached
		end
	end

	local pid = tostring(nixio.getpid())
	local tmp = "/tmp/zora-upd-api." .. pid .. ".json"
	local codef = "/tmp/zora-upd-code." .. pid
	local api_url = cfg.release_api_url or GITHUB_RELEASE_API
	local cmd = string.format(
		"curl -fsSL --connect-timeout 6 --max-time 12 -H %s -H %s -o %s -w '%%{http_code}' %s >%s 2>/dev/null",
		jsonm.shq("Accept: application/vnd.github+json"),
		jsonm.shq("User-Agent: zora-router"),
		jsonm.shq(tmp),
		jsonm.shq(api_url),
		jsonm.shq(codef)
	)
	os.execute(cmd)
	local code = trim(read_file(codef) or "")
	local raw = read_file(tmp) or ""
	os.remove(tmp)
	os.remove(codef)

	if code == "404" then
		local res = {
			success = true,
			running = true,
			current = cur,
			latest = cur,
			has_update = false,
			checked_at = now,
			status = "no_release",
			error = "no release published yet",
			cached = false,
		}
		save_json(cache_path, res)
		return res
	end

	if code ~= "200" or raw == "" then
		-- Fallback to web release redirect (not subject to GitHub REST API IP rate limits)
		local redf = "/tmp/zora-upd-red." .. pid
		local web_url = cfg.release_web_url or GITHUB_RELEASE_WEB
		local rcmd = string.format(
			"curl -sS -I --connect-timeout 6 --max-time 12 -o /dev/null -w '%%{http_code} %%{redirect_url}' -H %s %s >%s 2>/dev/null",
			jsonm.shq("User-Agent: zora-router"),
			jsonm.shq(web_url),
			jsonm.shq(redf)
		)
		os.execute(rcmd)
		local rline = trim(read_file(redf) or "")
		os.remove(redf)
		local _, rurl = rline:match("^(%d+)%s*(.*)$")
		rurl = trim(rurl or "")
		local ver = rurl:match("/releases/tag/[vV](%d+%.%d+%.%d+)") or rurl:match("v(%d+%.%d+%.%d+)")
		if ver then
			local tag = "v" .. ver
			local tarball_url = "https://github.com/rheatin/zora/releases/download/" .. tag .. "/zora-" .. ver .. ".tar.gz"
			local sha_url = tarball_url .. ".sha256"
			local has_update = (M.compare_semver(cur, ver) < 0)
			local res = {
				success = true,
				running = true,
				current = cur,
				latest = ver,
				tag_name = tag,
				has_update = has_update,
				published_at = "",
				html_url = rurl,
				body = "",
				tarball_url = tarball_url,
				sha_url = sha_url,
				checked_at = now,
				status = has_update and "update_available" or "up_to_date",
				source = "redirect",
				cached = false,
			}
			save_json(cache_path, res)
			return res
		end
		if rurl:match("/releases/?$") then
			local res = {
				success = true,
				running = true,
				current = cur,
				latest = cur,
				has_update = false,
				checked_at = now,
				status = "no_release",
				error = "no release published yet",
				cached = false,
			}
			save_json(cache_path, res)
			return res
		end

		local reason = (code ~= "" and code ~= "000") and ("HTTP " .. code) or "network unreachable"
		return {
			success = true,
			running = true,
			current = cur,
			latest = cur,
			has_update = false,
			checked_at = now,
			status = "offline",
			error = reason,
			cached = false,
		}
	end

	local okp, doc = pcall(jsonc.parse, raw)
	if not okp or type(doc) ~= "table" or type(doc.tag_name) ~= "string" or trim(doc.tag_name) == "" then
		return {
			success = true,
			running = true,
			current = cur,
			latest = cur,
			has_update = false,
			checked_at = now,
			status = "offline",
			error = "invalid release metadata",
			cached = false,
		}
	end

	local tag = trim(doc.tag_name)
	local latest = tag:gsub("^[vV]", "")
	local published_at = type(doc.published_at) == "string" and doc.published_at or ""
	local html_url = type(doc.html_url) == "string" and doc.html_url or ""
	local body = utf8_trunc(type(doc.body) == "string" and doc.body or "", 1500)

	local want_tar = "zora-" .. latest .. ".tar.gz"
	local want_sha = want_tar .. ".sha256"
	local tarball_url, sha_url = "", ""
	if type(doc.assets) == "table" then
		for _, a in ipairs(doc.assets) do
			if type(a) == "table" and type(a.name) == "string" and type(a.browser_download_url) == "string" then
				if a.name == want_tar then
					tarball_url = a.browser_download_url
				elseif a.name == want_sha then
					sha_url = a.browser_download_url
				end
			end
		end
	end

	local has_update = (M.compare_semver(cur, latest) < 0)
		and (tarball_url ~= "") and (sha_url ~= "")

	local res = {
		success = true,
		running = true,
		current = cur,
		latest = latest,
		tag_name = tag,
		has_update = has_update,
		published_at = published_at,
		html_url = html_url,
		body = body,
		tarball_url = tarball_url,
		sha_url = sha_url,
		checked_at = now,
		status = has_update and "update_available" or "up_to_date",
		cached = false,
	}
	save_json(cache_path, res)
	return res
end

function M.updatestatus()
	local cur = M.current_version()
	local st_path = cfg.update_status_file or UPDATE_STATUS_FILE
	local st = load_json(st_path, function() return nil end)
	if type(st) ~= "table" then
		return {
			success = true,
			running = true,
			state = "idle",
			progress = 0,
			current = cur,
		}
	end
	st.success = true
	st.running = true
	st.current = cur
	return st
end

function M.updateapply(tag)
	local cur = M.current_version()
	local raw_tag = trim(tostring(tag or ""))
	if raw_tag == "" then
		local chk = M.updatecheck(false)
		if type(chk) ~= "table" or not chk.has_update or type(chk.latest) ~= "string" or chk.latest == "" then
			return err((type(chk) == "table" and chk.error and chk.error ~= "") and chk.error or "no update available")
		end
		raw_tag = chk.latest
	end
	if not raw_tag:match("^v?%d+%.%d+%.%d+$") then
		return err("invalid version tag")
	end
	local ver = raw_tag:gsub("^v", "")

	local lock_path = cfg.update_lock_file or UPDATE_LOCK_FILE
	local lraw = read_file(lock_path)
	if type(lraw) == "string" then
		local lpid = tonumber(trim(lraw))
		if lpid and lpid > 0 then
			local alive = fs.access("/proc/" .. tostring(lpid))
				or (os.execute("kill -0 " .. tostring(lpid) .. " >/dev/null 2>&1") == 0)
			if alive then
				return err("update already running")
			end
		end
	end

	local st_path = cfg.update_status_file or UPDATE_STATUS_FILE
	save_json(st_path, {
		state = "starting",
		progress = 5,
		target = ver,
		current = cur,
		ts = os.time(),
		message = "Starting update",
	})

	local bin = cfg.update_bin or UPDATE_BIN
	local log_path = cfg.update_log_file or UPDATE_LOG_FILE
	os.execute(bin .. " " .. jsonm.shq(ver) .. " </dev/null >" .. jsonm.shq(log_path) .. " 2>&1 &")
	return ok({ started = true, target = ver, current = cur })
end

return M
