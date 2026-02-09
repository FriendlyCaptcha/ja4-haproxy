local mock_txn = {}

-- Converts each byte to 2-char hex. bin_to_hex("\x0a\xff") => "0aff"
local function bin_to_hex(binary)
    local hex = {}
    for i = 1, #binary do
        hex[#hex + 1] = string.format("%02x", binary:byte(i))
    end
    return table.concat(hex)
end

-- HAProxy funcs include fetches (txn.f:*) that return raw TLS handshake data,
-- and converters (txn.c:*) that transform data. We mock all of the ones that
-- we use in `ja4.lua`. Most of the test cases are integration tests though,
-- so we don't need a full implementation for all of them.
--
-- We don't actually use be2dec or be2hex anymore, but no harm in keeping them.

function mock_txn.create(opts)
    opts = opts or {}
    local vars = {}

    return {
        -- stores variables set via set_var()
        vars = vars,

        f = {
            ssl_fc_cipherlist_bin = function()
                return opts.cipherlist_bin or ""
            end,
            ssl_fc_extlist_bin = function()
                return opts.extlist_bin or ""
            end,
            ssl_fc_sigalgs_bin = function()
                return opts.sigalgs_bin or ""
            end,
            ssl_fc_supported_versions_bin = function()
                return opts.supported_versions_bin or ""
            end,
            ssl_fc_protocol_hello_id = function()
                return opts.protocol_hello_id or 0x0303
            end,
            ssl_fc_has_sni = function()
                return opts.has_sni and 1 or 0
            end,
            ssl_fc_alpn = function()
                return opts.alpn
            end,
            req_ver = function()
                return opts.req_ver
            end,
        },

        c = {
            -- converts binary to hex string. hex("\x0a\xff") => "0aff"
            hex = function(_, binary)
                if not binary then
                    return ""
                end
                return bin_to_hex(binary)
            end,

            -- Mock HAProxy's c:digest() with openssl. Inputs are always
            -- [0-9a-f,_] and are therefore shell-safe. Outputs raw binary.
            digest = function(_, data, _)
                local handle = assert(io.popen("printf '%s' '" .. data .. "' | openssl dgst -sha256 -binary"))
                local result = assert(handle:read("*a"))
                handle:close()
                return result
            end,

            -- Converts binary to hex string with separator between groups.
            -- be2hex("\x00\x05\x00\x0a", "-", 2) => "0005-000a"
            be2hex = function(_, binary, sep, group_size)
                if not binary or binary == "" then
                    return ""
                end
                sep = sep or ""
                group_size = group_size or 1
                local parts = {}
                for i = 1, #binary, group_size do
                    local chunk = binary:sub(i, i + group_size - 1)
                    local hex = {}
                    for j = 1, #chunk do
                        hex[#hex + 1] = string.format("%02x", chunk:byte(j))
                    end
                    parts[#parts + 1] = table.concat(hex)
                end
                return table.concat(parts, sep)
            end,

            -- Converts binary to decimal string, interpreting each group as big-endian integer.
            -- be2dec("\x00\x05\x00\x0a", "-", 2) => "5-10"
            be2dec = function(_, binary, sep, group_size)
                if not binary or binary == "" then
                    return ""
                end
                sep = sep or ""
                group_size = group_size or 2
                local parts = {}
                for i = 1, #binary, group_size do
                    local val = 0
                    for j = 0, group_size - 1 do
                        if i + j <= #binary then
                            val = val * 256 + binary:byte(i + j)
                        end
                    end
                    parts[#parts + 1] = tostring(val)
                end
                return table.concat(parts, sep)
            end,
        },

        -- stores a transaction variable (eg, "txn.ja4")
        set_var = function(_, name, value)
            vars[name] = value
        end,
    }
end

-- Creates a mock txn where a specified function throws an error.
-- Used to test that pcall wrapper ensures txn.ja4 is always set.
--
-- error_in options:
--   "protocol_hello_id" - ssl_fc_protocol_hello_id throws
--   "cipherlist_bin"    - ssl_fc_cipherlist_bin throws
--   "digest"            - txn.c.digest throws
function mock_txn.create_with_error(opts)
    opts = opts or {}
    local error_in = opts.error_in or "protocol_hello_id"
    local txn = mock_txn.create(opts)

    if error_in == "protocol_hello_id" then
        txn.f.ssl_fc_protocol_hello_id = function()
            error("simulated HAProxy function failure")
        end
    elseif error_in == "cipherlist_bin" then
        txn.f.ssl_fc_cipherlist_bin = function()
            error("simulated HAProxy function failure")
        end
    elseif error_in == "digest" then
        -- Provide non-empty data so the code actually reaches the digest call
        -- (empty lists short-circuit to "000000000000" without calling digest)
        txn.f.ssl_fc_cipherlist_bin = function()
            return "\x00\x01"
        end
        txn.c.digest = function()
            error("simulated HAProxy converter failure")
        end
    end

    return txn
end

return mock_txn
