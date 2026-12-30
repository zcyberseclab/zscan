-- CodeBuddy / WorkBuddy gateway (Tencent): version, auth status, proxy version.
-- All endpoints below answer without authentication.
function Analyze(info)
    if not info.IP or not info.Port then return info end
    info.Extra = info.Extra or {}

    -- 1) Server header, e.g. "wb-proxy/2.2.1 Python/3.11.18"
    local srv = info.Headers and info.Headers["Server"]
    if srv then
        info.Extra["wb_proxy"] = string.match(srv, "[Ww][Bb]%-[Pp][Rr][Oo][Xx][Yy]/([%w%.%-]+)")
        if info.Extra["wb_proxy"] then
            -- python only when it directly follows wb-proxy/x.y in the same header
            info.Extra["python"] = string.match(srv,
                "[Ww][Bb]%-[Pp][Rr][Oo][Xx][Yy]/[%w%.%-]+%s*[Pp]ython/([%w%.%-]+)")
        end
        info.Extra["nginx"] = string.match(srv, "nginx/([%d%.]+)")
    end

    -- 2) Unauthenticated endpoints: try the detected scheme first, then the other one
    local https = (info.Protocol == "https")
    local urls = {
        string.format("%s://%s:%d", https and "https" or "http", info.IP, info.Port),
        string.format("%s://%s:%d", https and "http" or "https", info.IP, info.Port),
    }
    local function fetch(path)
        for _, base in ipairs(urls) do
            local ok, resp = pcall(http.get, base .. path,
                { timeout = 4, headers = { ["User-Agent"] = "Mozilla/5.0" } })
            if ok and resp and resp.status == 200 and resp.body and #resp.body > 0 then
                return resp.body
            end
        end
        return nil
    end

    -- 3) Product version from the public OpenAPI document
    local api = fetch("/api/openapi.json")
    if api and string.find(api, "CodeBuddy Code API", 1, true) then
        local ver = string.match(api, '"version"%s*:%s*"([%w%.%-]+)"')
        if ver then
            info.Version = ver
            info.Extra["version_source"] = "openapi"
        end
    end

    -- 4) Whether password authentication is enabled on the gateway
    local auth = fetch("/api/v1/auth/status")
    if auth then
        info.Extra["authEnabled"]   = string.match(auth, '"authEnabled"%s*:%s*(%a+)')
        info.Extra["authenticated"] = string.match(auth, '"authenticated"%s*:%s*(%a+)')
    end

    return info
end