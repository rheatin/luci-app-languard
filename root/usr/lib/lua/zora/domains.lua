-- zora/domains.lua — AdGuard-grade DNS domain blocker (dnsmasq servers-file + addnhosts)
--
-- Dnsmasq 2.93 (OpenWrt 25.12) re-reads --servers-file on SIGHUP without restarting:
--   server=/domain/               -> NXDOMAIN for domain and ALL *.domain subdomains
--   server=/allow.sub.domain/UP   -> allowlist override forwarded to real upstream (e.g. honk 127.0.0.1#5399)
-- Main files are truncated in-place to preserve inode across ujail bind-mounts.

local fs = require "nixio.fs"
local nixio = require "nixio"
local sys = require "luci.sys"
local jsonm = require "zora.json"

local M = {}

local D = {}
M.MAX_DOMAINS = 20000
local HITS_CACHE_FILE = "/tmp/zora-dnshits-cache.json"
local HITS_CACHE_TTL = 12

local function shq(v)
	return "'" .. tostring(v or ""):gsub("'", "'\\''") .. "'"
end

function M.setup(deps)
	D = deps or {}
end

local function ok(t)
	t = t or {}
	t.success = true
	t.running = true
	return t
end

local function err(m) return { success = false, error = m } end

local function trim(s) return (tostring(s or ""):gsub("^%s+", ""):gsub("%s+$", "")) end

local function normalize_domain(name)
	return trim(name):lower():gsub("^%*?%.?", ""):gsub("%.$", "")
end

local function now_ts()
	if D.now_fn then return D.now_fn() end
	return os.time()
end

local function sdir()
	return D.STATE_DIR or (type(D.domain_file) == "string" and D.domain_file:match("^(.+)/[^/]+$")) or "/etc/zora"
end

local function hosts_path()
	return D.hosts or (sdir() .. "/domainblock.hosts")
end

local function servers_path()
	return D.servers_file or (sdir() .. "/domainblock.servers")
end

local function hits_cache_path()
	return D.hits_cache or HITS_CACHE_FILE
end

local function with_lock(fn)
	local p = D.domain_file or (sdir() .. "/domains.json")
	local lk = jsonm.lock(p, 3)
	if not lk then return err("busy, retry") end
	local ok_r, r1, r2 = pcall(fn)
	jsonm.unlock(lk)
	if not ok_r then return err(tostring(r1)) end
	return r1, r2
end
M.with_lock = with_lock

-- ---------- 状态 ----------
function M.load()
	local d = D.load_json_map(D.domain_file, function()
		return { enabled = true, paused_until = 0, names = {}, allow = {} }
	end)
	d.names = type(d.names) == "table" and d.names or {}
	d.allow = type(d.allow) == "table" and d.allow or {}
	if d.enabled == nil then d.enabled = true end
	d.paused_until = tonumber(d.paused_until) or 0
	return d
end

function M.save(d)
	return D.save_json_map(D.domain_file, d)
end

-- 只接受主机名。带路径、通配符或纯数字末段的都拒掉,
-- 免得把正文和版本号写进名单。
function M.is_token(tok)
	if type(tok) ~= "string" then return false end
	if #tok < 4 or #tok > 253 then return false end
	if not tok:match("^[%w][%w%.%-]*$") then return false end
	if not tok:find(".", 1, true) then return false end
	if tok:match("^[%d%.]+$") then return false end
	local tld = tok:match("%.([%a]+)$")
	if not tld or #tld < 2 or #tld > 24 then return false end
	if tok:match("%.lan$") or tok:match("%.local$") or tok:match("%.arpa$")
		or tok:match("%.localhost$") then return false end
	return true
end

-- Check exact match or any parent domain against a lookup set (hierarchical allow/block).
function M.match_suffix(map, domain)
	if type(map) ~= "table" or type(domain) ~= "string" or domain == "" then return nil end
	local cur = domain:lower()
	while cur and cur ~= "" do
		if map[cur] ~= nil then return cur end
		local dot = cur:find(".", 1, true)
		if not dot then break end
		cur = cur:sub(dot + 1)
	end
	return nil
end

local function is_active(d, now)
	if not d.enabled then return false end
	local pu = tonumber(d.paused_until) or 0
	if pu > 0 and (now or now_ts()) < pu then return false end
	return true
end

local function chmod644(p)
	-- rpcd 的 umask 很严,dnsmasq 以非特权身份跑,读不到权限过紧的文件
	local okm, r = pcall(fs.chmod, p, "644")
	if not okm or not r then
		os.execute("chmod 644 " .. shq(p) .. " >/dev/null 2>&1")
	end
end

local function get_dnsmasq_upstream()
	if D.upstream ~= nil then return D.upstream end
	local raw = trim(sys.exec("uci -q get dhcp.@dnsmasq[0].server 2>/dev/null") or "")
	if raw ~= "" then
		for tok in raw:gmatch("[^%s]+") do
			-- Pick first plain upstream IP or IP#port (skip /domain/ rules)
			if not tok:find("/", 1, true) and tok ~= "" then
				return tok
			end
		end
	end
	-- OpenWrt default upstreams live in resolv.conf.auto when UCI server is empty
	local rfiles = D.resolv_files or { "/tmp/resolv.conf.d/resolv.conf.auto", "/tmp/resolv.conf.auto" }
	for _, rf in ipairs(rfiles) do
		local fh = io.open(rf, "r")
		if fh then
			for line in fh:lines() do
				local ns = line:match("^%s*nameserver%s+([%x:%.]+)")
				if ns and ns ~= "" then
					fh:close()
					return ns
				end
			end
			fh:close()
		end
	end
	return ""
end

local function serversfile_state()
	local sf = servers_path()
	local cur = trim(sys.exec("uci -q get dhcp.@dnsmasq[0].serversfile 2>/dev/null") or "")
	if cur == sf then return true, "" end
	if cur ~= "" then return false, cur end
	return false, ""
end

local function write_hosts(f, d, now)
	if not is_active(d, now) then
		f:write("# generated by zora - disabled or paused\n")
		return
	end
	f:write("# generated by zora - edits are lost on the next refresh\n")
	local allow = type(d.allow) == "table" and d.allow or {}
	for name in pairs(d.names) do
		if not M.match_suffix(allow, name) then
			f:write("0.0.0.0 ", name, "\n")
			f:write(":: ", name, "\n")
		end
	end
end

-- Build dnsmasq --servers-file content for true AdGuard-grade suffix blocking.
-- Supports allowlist overrides on subdomains when an upstream server is known (e.g. honk 127.0.0.1#5399).
local function write_servers(f, d, now)
	if not is_active(d, now) then
		if f then f:write("# generated by zora - disabled or paused\n") end
		return 0, 0
	end
	if f then f:write("# generated by zora - edits are lost on the next refresh\n") end
	local allow = type(d.allow) == "table" and d.allow or {}
	local upstream = get_dnsmasq_upstream()

	-- Build reverse map of parent domain -> true if any allow entry is a strict subdomain of it
	local has_child_allow = {}
	for al in pairs(allow) do
		local cur = al
		while true do
			local dot = cur:find(".", 1, true)
			if not dot then break end
			cur = cur:sub(dot + 1)
			if cur ~= "" then has_child_allow[cur] = true end
		end
	end

	local blocked_cnt, skipped_parent = 0, 0
	local keys = {}
	for name in pairs(d.names) do keys[#keys + 1] = name end
	table.sort(keys)
	for _, name in ipairs(keys) do
		if not M.match_suffix(allow, name) then
			-- If a subdomain is allowlisted and we don't have a real upstream to emit an override,
			-- skip blocking the parent suffix so we never break the allowlisted subdomain.
			if has_child_allow[name] and upstream == "" then
				skipped_parent = skipped_parent + 1
			else
				if f then f:write("server=/", name, "/\n") end
				blocked_cnt = blocked_cnt + 1
			end
		end
	end
	if f and upstream ~= "" then
		local akeys = {}
		for al in pairs(allow) do akeys[#akeys + 1] = al end
		table.sort(akeys)
		for _, al in ipairs(akeys) do
			if M.match_suffix(d.names, al) then
				f:write("server=/", al, "/", upstream, "\n")
			end
		end
	end
	return blocked_cnt, skipped_parent
end

function M.render_hosts()
	local path = hosts_path()
	local d = M.load()
	local now = now_ts()
	local feat = jsonm.load_features and jsonm.load_features(sdir()) or nil
	if feat and feat.adblock == false then
		d = { enabled = false, paused_until = 0, names = {}, allow = {} }
	end

	local ok_main = false
	local f = io.open(path, "w")
	if f then
		write_hosts(f, d, now)
		if f:close() ~= false then
			chmod644(path)
			ok_main = true
		end
	end

	local ok_live = false
	local live_dir = D.live_hosts_dir
	if live_dir == nil then live_dir = "/tmp/hosts" end
	if live_dir ~= "" and fs.stat(live_dir, "type") == "dir" then
		local live_path = live_dir .. "/zora-domainblock.hosts"
		local live_tmp = live_dir .. "/.zora-domainblock." .. tostring(nixio.getpid()) .. ".tmp"
		local lf = io.open(live_tmp, "w")
		if lf then
			write_hosts(lf, d, now)
			if lf:close() ~= false then
				chmod644(live_tmp)
				if os.rename(live_tmp, live_path) then
					ok_live = true
				else
					os.remove(live_tmp)
				end
			else
				os.remove(live_tmp)
			end
		end
	end

	-- Also keep servers-file synced (inode-preserving truncate for ujail bind-mount)
	local sf = servers_path()
	local sf_f = io.open(sf, "w")
	if sf_f then
		write_servers(sf_f, d, now)
		if sf_f:close() ~= false then
			chmod644(sf)
		end
	end

	return ok_main or ok_live
end

-- dnsmasq 只有在 addnhosts/serversfile 里登记后才会读这些文件;只补一次,不是每次刷新
function M.ensure_entry()
	local path = hosts_path()
	local sf = servers_path()
	local changed = false
	local listed = false
	local conflict = ""
	local fh = io.popen("uci -q get dhcp.@dnsmasq[0].addnhosts 2>/dev/null", "r")
	if fh then
		for line in fh:lines() do
			if line:find(path, 1, true) then listed = true end
		end
		fh:close()
	end
	if not listed then
		if sys.call(string.format("uci add_list dhcp.@dnsmasq[0].addnhosts=%s", shq(path))) == 0 then
			changed = true
		end
	end
	local cur_sf = trim(sys.exec("uci -q get dhcp.@dnsmasq[0].serversfile 2>/dev/null") or "")
	if cur_sf == "" then
		if sys.call(string.format("uci set dhcp.@dnsmasq[0].serversfile=%s", shq(sf))) == 0 then
			changed = true
		end
	elseif cur_sf ~= sf then
		conflict = cur_sf
	end
	if changed then
		if sys.call("uci commit dhcp") ~= 0 then
			changed = false
		end
	end
	return changed, conflict
end

-- 只写文件并 HUP。写 uci 条目属于启动期基础设施,放在 ensure() 里。
function M.apply()
	M.render_hosts()
	sys.call("kill -HUP $(pidof dnsmasq) 2>/dev/null")
	os.remove(hits_cache_path())
end

-- 启动路径专用:确保登记,缺了就重启一次 dnsmasq(HUP 读不到新 uci 条目)
function M.ensure()
	M.render_hosts()
	local changed, conflict = M.ensure_entry()
	if changed then
		sys.call("/etc/init.d/dnsmasq restart >/dev/null 2>&1")
		return ok({ restarted = true, serversfile_conflict = conflict })
	end
	sys.call("kill -HUP $(pidof dnsmasq) 2>/dev/null")
	return ok({ restarted = false, serversfile_conflict = conflict })
end

-- Called from periodic tick: auto-resume once paused_until expires (zero flash churn otherwise)
function M.check_resume(now)
	local res = with_lock(function()
		local d = M.load()
		local pu = tonumber(d.paused_until) or 0
		if pu > 0 and (now or now_ts()) >= pu then
			d.paused_until = 0
			M.save(d)
			M.apply()
			return true
		end
		return false
	end)
	return res == true
end

local function dns_logging()
	return (trim(sys.exec("uci -q get dhcp.@dnsmasq[0].logqueries 2>/dev/null") or "") == "1")
end

-- Detect whether dnsmasq sits in front of honk/upstream or is bypassed by OpenClash DNS hijack.
function M.dns_topology()
	local upstream = get_dnsmasq_upstream()
	local sf_ok, sf_conflict = serversfile_state()
	local oc_en = trim(sys.exec("uci -q get openclash.config.enable 2>/dev/null") or "")
	local oc_hijack = trim(sys.exec("uci -q get openclash.config.dns_hijack 2>/dev/null") or "")
	local hijack_mode = "none"
	local note = ""
	if oc_en == "1" and oc_hijack ~= "" and oc_hijack ~= "0" then
		hijack_mode = "openclash_hijack"
		note = "OpenClash DNS hijack detected; disable redirect or forward via dnsmasq"
	elseif upstream:find("#5399", 1, true) then
		hijack_mode = "honk_behind_dnsmasq"
		note = "dnsmasq intercepts first, then forwards allowed queries to honk (:5399)"
	elseif upstream ~= "" then
		hijack_mode = "dnsmasq_upstream"
		note = "dnsmasq intercepts first, then forwards allowed queries to " .. upstream
	else
		hijack_mode = "dnsmasq_direct"
		note = "dnsmasq handles DNS directly"
	end
	if sf_conflict ~= "" then
		note = note .. "; serversfile conflict: " .. sf_conflict
	end
	return {
		mode = hijack_mode,
		upstream = upstream,
		hijacked = (hijack_mode == "openclash_hijack"),
		serversfile_registered = sf_ok,
		serversfile_conflict = sf_conflict,
		rule_mode = sf_ok and "suffix" or "exact",
		note = note,
	}
end

function M.adguard_status()
	local d = M.load()
	local now = now_ts()
	local cnt, allow_cnt, manual_cnt, feed_cnt = 0, 0, 0, 0
	for _, meta in pairs(d.names) do
		cnt = cnt + 1
		if type(meta) == "table" and meta.source == "feed" then
			feed_cnt = feed_cnt + 1
		else
			manual_cnt = manual_cnt + 1
		end
	end
	for _ in pairs(d.allow) do allow_cnt = allow_cnt + 1 end
	local pu = tonumber(d.paused_until) or 0
	local paused = (pu > 0 and pu > now)
	local feat = jsonm.load_features and jsonm.load_features(sdir()) or nil
	local feat_on = (not feat) or (feat.adblock ~= false)
	local active = is_active(d, now) and feat_on
	local skipped_parent = 0
	if active then
		local _, sp = write_servers(nil, d, now)
		skipped_parent = sp
	end
	local topo = M.dns_topology()
	return ok({
		enabled = d.enabled,
		feature_enabled = feat_on,
		active = active,
		paused = paused,
		paused_until = paused and pu or 0,
		count = cnt,
		manual_count = manual_cnt,
		feed_count = feed_cnt,
		allow_count = allow_cnt,
		skipped_parent = skipped_parent,
		serversfile_conflict = topo.serversfile_conflict,
		upstream_available = (topo.upstream ~= ""),
		max_domains = M.MAX_DOMAINS,
		log_enabled = dns_logging(),
		topology = topo,
	})
end

-- ---------- 对外方法 ----------
function M.hits(limit)
	limit = tonumber(limit) or 50
	local feat = jsonm.load_features and jsonm.load_features(sdir()) or nil
	if feat and (feat.adblock == false or feat.dns_radar == false) then
		return { success = true, running = true, enabled = false, feature_enabled = false, hits = {}, count = 0 }
	end
	local d = M.load()
	local now = now_ts()
	if not is_active(d, now) then
		return { success = true, running = true, enabled = dns_logging(), feature_enabled = true, paused = (d.paused_until > now), hits = {}, count = 0 }
	end
	if not dns_logging() then
		return { success = true, running = true, enabled = false, feature_enabled = true, hits = {}, count = 0 }
	end
	-- 12s tmpfs cache prevents hammering logread on every dashboard/tab poll
	local cfile = hits_cache_path()
	local c = jsonm.load(cfile, function() return nil end)
	if type(c) == "table" and c.ts and (now - (tonumber(c.ts) or 0)) < HITS_CACHE_TTL and type(c.hits) == "table" then
		local out = {}
		local lim = math.min(#c.hits, limit)
		for i = 1, lim do out[i] = c.hits[i] end
		return { success = true, running = true, enabled = true, feature_enabled = true, hits = out, count = tonumber(c.count) or #c.hits, cached = true }
	end

	local blocked = d.names
	local allow = d.allow
	local hits = {}
	-- rpcd worker 的 io.popen 读大量 logread 会挂;走 PID 临时文件
	local tmp = "/tmp/zora-dnshits." .. tostring(nixio.getpid()) .. ".log"
	sys.call("logread 2>/dev/null | grep -F 'query[' | tail -n 4000 > " .. shq(tmp) .. " 2>/dev/null")
	local fh = io.open(tmp, "r")
	if fh then
		for line in fh:lines() do
			local dom, ip = line:match("query%[%w+%]%s+(%S+)%s+from%s+([%x:%.]+)")
			if dom and ip then
				local ldom = dom:lower():gsub("%.$", "")
				if M.match_suffix(blocked, ldom) and not M.match_suffix(allow, ldom) then
					hits[#hits + 1] = { domain = ldom, ip = ip }
				end
			end
		end
		fh:close()
	end
	os.remove(tmp)
	local out_all = {}
	for i = #hits, math.max(1, #hits - 200 + 1), -1 do
		out_all[#out_all + 1] = hits[i]
	end
	jsonm.save(cfile, { ts = now, count = #hits, hits = out_all })
	local out = {}
	for i = 1, math.min(#out_all, limit) do out[i] = out_all[i] end
	return { success = true, running = true, enabled = true, feature_enabled = true, hits = out, count = #hits }
end

function M.togglelog(on_)
	local on = (on_ ~= false and on_ ~= "0" and on_ ~= "false")
	sys.call(string.format("uci set dhcp.@dnsmasq[0].logqueries=%s; uci commit dhcp",
		on and "1" or "0"))
	sys.call("/etc/init.d/dnsmasq reload >/dev/null 2>&1")
	os.remove(hits_cache_path())
	return ok({ enabled = on })
end

function M.list(q)
	local d = M.load()
	local now = now_ts()
	local query = trim(q):lower()
	local total = 0
	local matched = {}
	for name, meta in pairs(d.names) do
		total = total + 1
		if query == "" or name:lower():find(query, 1, true) then
			local m = type(meta) == "table" and meta or {}
			local is_allowed = M.match_suffix(d.allow, name) ~= nil
			matched[#matched + 1] = {
				domain = name, since = m.since, note = m.note,
				source = m.source or "manual", feed = m.feed,
				allowed = is_allowed,
				shadowed = is_allowed,
			}
		end
	end
	if query ~= "" then
		local dot_q = "." .. query
		local function rank(dom)
			local ld = dom:lower()
			if ld == query then return 0 end
			if #ld > #dot_q and ld:sub(-#dot_q) == dot_q then return 1 end
			return 2
		end
		table.sort(matched, function(a, b)
			local ra, rb = rank(a.domain), rank(b.domain)
			if ra ~= rb then return ra < rb end
			return (a.since or 0) > (b.since or 0)
		end)
	else
		table.sort(matched, function(a, b) return (a.since or 0) > (b.since or 0) end)
	end
	local out = {}
	for i = 1, math.min(#matched, 500) do out[i] = matched[i] end

	local allow_list = {}
	for name, meta in pairs(d.allow) do
		local m = type(meta) == "table" and meta or {}
		allow_list[#allow_list + 1] = { name = name, since = m.since, note = m.note }
	end
	table.sort(allow_list, function(a, b) return (a.since or 0) > (b.since or 0) end)

	local pu = tonumber(d.paused_until) or 0
	return {
		success = true, running = true, enabled = d.enabled,
		paused = (pu > 0 and pu > now),
		paused_until = (pu > 0 and pu > now) and pu or 0,
		count = total, matched = #matched, domains = out, items = out,
		allow = allow_list, allow_count = #allow_list,
		max_domains = M.MAX_DOMAINS,
		file = hosts_path(),
		servers_file = servers_path(),
	}
end

function M.add(name, note)
	local norm = normalize_domain(name)
	if not M.is_token(norm) then return err("not a domain") end
	return with_lock(function()
		local d = M.load()
		local cleared_allow = d.allow[norm] ~= nil
		if cleared_allow then d.allow[norm] = nil end
		if d.names[norm] then
			if cleared_allow then
				M.save(d)
				M.apply()
			end
			return ok({ domain = norm, duplicate = true })
		end
		local cnt = 0
		for _ in pairs(d.names) do cnt = cnt + 1 end
		if cnt >= M.MAX_DOMAINS then return err("domain list is full") end
		local clean_note = (type(note) == "string" and trim(note) ~= "") and trim(note) or nil
		d.names[norm] = { since = now_ts(), source = "manual", note = clean_note }
		M.save(d)
		M.apply()
		return ok({ domain = norm })
	end)
end

function M.del(name)
	local norm = normalize_domain(name)
	return with_lock(function()
		local d = M.load()
		if not d.names[norm] then return err("not in the list") end
		d.names[norm] = nil
		M.save(d)
		M.apply()
		return ok({})
	end)
end

-- Keep feed-sourced entries shadowed in d.names so allow_del restores blocking immediately.
function M.allow_add(name, note)
	local norm = normalize_domain(name)
	if not M.is_token(norm) then return err("not a domain") end
	return with_lock(function()
		local d = M.load()
		local clean_note = (type(note) == "string" and trim(note) ~= "") and trim(note) or nil
		d.allow[norm] = { since = now_ts(), note = clean_note }
		local had_block = false
		if d.names[norm] then
			had_block = true
			if (d.names[norm].source or "manual") ~= "feed" then
				d.names[norm] = nil
			end
		end
		M.save(d)
		M.apply()
		local cnt, allow_cnt = 0, 0
		for _ in pairs(d.names) do cnt = cnt + 1 end
		for _ in pairs(d.allow) do allow_cnt = allow_cnt + 1 end
		return ok({ name = norm, removed_block = had_block, count = cnt, allow_count = allow_cnt })
	end)
end

function M.allow_del(name)
	local norm = normalize_domain(name)
	return with_lock(function()
		local d = M.load()
		d.allow[norm] = nil
		M.save(d)
		M.apply()
		local allow_cnt = 0
		for _ in pairs(d.allow) do allow_cnt = allow_cnt + 1 end
		return ok({ name = norm, allow_count = allow_cnt })
	end)
end

function M.pause(seconds)
	local secs = tonumber(seconds) or 0
	return with_lock(function()
		local d = M.load()
		if secs <= 0 then
			d.paused_until = 0
		else
			if secs > 86400 * 7 then secs = 86400 * 7 end
			d.paused_until = now_ts() + math.floor(secs)
		end
		M.save(d)
		M.apply()
		os.remove(hits_cache_path())
		return ok({ paused = d.paused_until > 0, paused_until = d.paused_until, enabled = d.enabled })
	end)
end

function M.toggle(on_)
	return with_lock(function()
		local d = M.load()
		d.enabled = not (on_ == false or on_ == "0" or on_ == "false")
		if d.enabled then d.paused_until = 0 end
		M.save(d)
		M.apply()
		os.remove(hits_cache_path())
		return ok({ enabled = d.enabled, paused_until = d.paused_until })
	end)
end

return M
