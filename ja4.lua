-- A Lua script for HAProxy that generates JA4 TLS client fingerprints.
-- Version: v0.0.1

-- JA4 Algorithm: Copyright (c) 2023 FoxIO (BSD 3-Clause License)
-- See https://github.com/FoxIO-LLC/ja4 for algorithm specification

-- Fallback fingerprint used when an error occurs during computation.
local FALLBACK_FINGERPRINT = "t00i0000_000000000000_000000000000"

-- Lookup table for IANA TLS params. Computed once on load (not every request).
-- Benchmarks showed it improved throughput in multi-threaded workloads 7-10%.
-- Table lookup misses safely fallback to string.format(). In constrained
-- single-thread envs, the table (~251KB) should still fit in L2 cache.
local HEX_LOOKUP = {}

-- 0x0000 to 0x0a00 :: Base range
for i = 0, 2560 do
    HEX_LOOKUP[i] = string.format("%04x", i)
end

-- 0x1300 to 0x13ff :: TLS 1.3 cipher suites
for i = 4864, 5119 do
    HEX_LOOKUP[i] = string.format("%04x", i)
end

-- 0xc000 to 0xc1ff :: EC/ARIA/Camellia/CCM/GOSTR cipher suites
for i = 49152, 49663 do
    HEX_LOOKUP[i] = string.format("%04x", i)
end

-- 0xcc00 to 0xccff :: ChaCha20 cipher suites
for i = 52224, 52479 do
    HEX_LOOKUP[i] = string.format("%04x", i)
end

-- 0xd000 to 0xd0ff :: ECDHE-PSK cipher suites
for i = 53248, 53503 do
    HEX_LOOKUP[i] = string.format("%04x", i)
end

-- 0x5600 :: TLS_FALLBACK_SCSV
HEX_LOOKUP[22016] = "5600"

-- Isolated high extension values
HEX_LOOKUP[64768] = "fd00" -- ech_outer_extensions
HEX_LOOKUP[65037] = "fe0d" -- encrypted_client_hello
HEX_LOOKUP[65281] = "ff01" -- renegotiation_info

local TLS_VERSIONS = {
    [0xfeff] = "d1", -- DTLS 1.0
    [0xfefd] = "d2", -- DTLS 1.2
    [0xfefc] = "d3", -- DTLS 1.3
    [0x0304] = "13", -- TLSv1.3
    [0x0303] = "12", -- TLSv1.2
    [0x0302] = "11", -- TLSv1.1
    [0x0301] = "10", -- TLSv1.0
    [0x0300] = "s3", -- SSLv3
    [0x0002] = "s2", -- SSLv2
}

local DTLS_VERSIONS = {
    [0xfeff] = true, -- DTLS 1.0
    [0xfefd] = true, -- DTLS 1.2
    [0xfefc] = true, -- DTLS 1.3
}

local EXCLUDED_EXTENSIONS = {
    [0] = true, -- SNI extension
    [16] = true, -- ALPN extension
}

-- `txn` is like context for each TLS handshake. You get `txn.f` fetch methods
-- that return connection data, and `txn.c` converter methods that transform.
-- We pass `1` to some `txn.f` methods to enable GREASE filtering.

-- Benchmarks showed that keeping logic in one function (instead of splitting
-- up into helper functions) improved throughput by ~7-10%.
local function _ja4(txn)
    --------------------------------------------
    -- Detect protocol (t=TLS, d=DTLS, q=QUIC)
    --------------------------------------------
    local protocol_id = txn.f:ssl_fc_protocol_hello_id()
    local is_dtls = DTLS_VERSIONS[protocol_id]
    local protocol
    if is_dtls then
        protocol = "d"
    else
        local http_version = txn.f:req_ver()
        if http_version and string.sub(http_version, 1, 1) == "3" then
            protocol = "q"
        else
            protocol = "t"
        end
    end

    -------------------------------------------------------------------------
    -- Detect TLS version from supported_versions (fallback to protocol_id)
    -------------------------------------------------------------------------
    local version
    local supported_versions = txn.f:ssl_fc_supported_versions_bin(1)
    if supported_versions and #supported_versions >= 2 then
        local newest_version = nil
        for i = 1, #supported_versions - 1, 2 do
            -- `>` means big-endian byte order. `I2` means unsigned 2-byte int.
            local ver = string.unpack(">I2", supported_versions, i)
            if TLS_VERSIONS[ver] then
                if
                    not newest_version
                    or (is_dtls and ver < newest_version)
                    or (not is_dtls and ver > newest_version)
                then
                    newest_version = ver
                end
            end
        end
        if newest_version then
            version = TLS_VERSIONS[newest_version]
        end
    end
    if not version then
        version = TLS_VERSIONS[protocol_id] or "00"
    end

    --------------------------------------------------------------
    -- Extract ALPN (first and last char of negotiated protocol)
    --------------------------------------------------------------
    local alpn
    local alpn_value = txn.f:ssl_fc_alpn()
    if not alpn_value or alpn_value == "" then
        alpn = "00"
    else
        local first_char, last_char = string.sub(alpn_value, 1, 1), string.sub(alpn_value, -1)
        -- byte comparison is ~25% faster than char:match('%w')
        -- 0-9 (48-57), A-Z (65-90), a-z (97-122)
        local b1 = string.byte(first_char)
        local b2 = string.byte(last_char)
        local alnum1 = (b1 >= 48 and b1 <= 57) or (b1 >= 65 and b1 <= 90) or (b1 >= 97 and b1 <= 122)
        local alnum2 = (b2 >= 48 and b2 <= 57) or (b2 >= 65 and b2 <= 90) or (b2 >= 97 and b2 <= 122)
        if not alnum1 or not alnum2 then
            first_char = string.sub(string.format("%x", b1), 1, 1)
            last_char = string.sub(string.format("%x", b2), -1)
        end
        alpn = first_char .. last_char
    end

    --------------------------------------
    -- Parse ciphers (sorted hex values)
    --------------------------------------
    local ciphers = {}
    local cipher_bin = txn.f:ssl_fc_cipherlist_bin(1)
    if cipher_bin and #cipher_bin >= 2 then
        for i = 1, #cipher_bin - 1, 2 do
            local value = string.unpack(">I2", cipher_bin, i)
            ciphers[#ciphers + 1] = HEX_LOOKUP[value] or string.format("%04x", value)
        end
        table.sort(ciphers)
    end

    -----------------------------------------------------------------
    -- Parse extensions (sorted hex values, excluding SNI and ALPN)
    -----------------------------------------------------------------
    local extensions = {}
    local extension_count = 0
    local ext_bin = txn.f:ssl_fc_extlist_bin(1)
    if ext_bin and #ext_bin >= 2 then
        for i = 1, #ext_bin - 1, 2 do
            local value = string.unpack(">I2", ext_bin, i)
            extension_count = extension_count + 1
            if not EXCLUDED_EXTENSIONS[value] then
                extensions[#extensions + 1] = HEX_LOOKUP[value] or string.format("%04x", value)
            end
        end
        table.sort(extensions)
    end

    ---------------------------------------------------------
    -- Parse signature algorithms (preserve original order)
    ---------------------------------------------------------
    local signature_algorithms = {}
    local sigalg_bin = txn.f:ssl_fc_sigalgs_bin(1)
    if sigalg_bin and #sigalg_bin >= 2 then
        local count = 0
        for i = 1, #sigalg_bin - 1, 2 do
            count = count + 1
            local value = string.unpack(">I2", sigalg_bin, i)
            signature_algorithms[count] = HEX_LOOKUP[value] or string.format("%04x", value)
        end
    end

    local cipher_list = table.concat(ciphers, ",")
    local extension_list = table.concat(extensions, ",")
    local signature_algorithm_list = table.concat(signature_algorithms, ",")

    -----------------------------------
    -- Prepare JA4_a (various fields)
    -----------------------------------
    local has_sni = txn.f:ssl_fc_has_sni()

    -- By default, Haproxy converts bools to ints when passing them to Lua.
    -- One Lua gotcha is that 0 is truthy! HAProxy 3.1 or later can be told
    -- to return bools by setting `tune.lua.bool-sample-conversion normal`.
    -- We handle both cases.
    local sni_char = (has_sni == true or has_sni == 1) and "d" or "i"
    local cipher_count = math.min(#ciphers, 99)
    local ext_count = math.min(extension_count, 99)
    -- String concatenation is faster than string.format in LuaJIT
    local fingerprint_prefix = protocol
        .. version
        .. sni_char
        .. (cipher_count < 10 and "0" or "")
        .. cipher_count
        .. (ext_count < 10 and "0" or "")
        .. ext_count
        .. alpn

    ----------------------------------------------------
    -- Prepare JA4_b (truncated hash of cipher suites)
    ----------------------------------------------------
    local cipher_hash
    if cipher_list == "" then
        cipher_hash = "000000000000"
    else
        -- lower() is necessary as txn.c:hex returns uppercase characters
        cipher_hash = string.lower(string.sub(txn.c:hex(txn.c:digest(cipher_list, "sha256")), 1, 12))
    end

    --------------------------------------------------------------------
    -- Prepare JA4_c (truncated hash of extensions and sig algorithms)
    --------------------------------------------------------------------
    local extension_hash
    if extension_list == "" then
        extension_hash = "000000000000"
    elseif signature_algorithm_list ~= "" then
        local hash_input = extension_list .. "_" .. signature_algorithm_list
        extension_hash = string.lower(string.sub(txn.c:hex(txn.c:digest(hash_input, "sha256")), 1, 12))
    else
        extension_hash = string.lower(string.sub(txn.c:hex(txn.c:digest(extension_list, "sha256")), 1, 12))
    end

    -------------------------------------
    -- Make accessible to haproxy rules
    -------------------------------------
    txn:set_var("txn.ja4", fingerprint_prefix .. "_" .. cipher_hash .. "_" .. extension_hash)
end

-- Wrapper that catches errors during fingerprint computation. Without pcall,
-- an uncaught Lua error causes HAProxy to continue with var(txn.ja4) unset
-- (not a 50x response). We catch errors so the var is always set, preventing
-- failures in downstream rules that depend on it.
local function ja4(txn)
    local success, err = pcall(_ja4, txn)
    if not success then
        ---@diagnostic disable-next-line: redundant-parameter
        core.Warning("ja4.lua: fingerprint failed: " .. tostring(err))
        txn:set_var("txn.ja4", FALLBACK_FINGERPRINT)
    end
end

-- core.register_action(name, actions, func, nb_args)
--   name    : Action name, invoked as `lua.<name>` in HAProxy config
--   actions : List of HAProxy directives where this action can be used (eg, http-request)
--   func    : The Lua function to call
--   nb_args : Number of additional arguments the function accepts (default: 0)
---@diagnostic disable-next-line: redundant-parameter
core.register_action("ja4", { "tcp-req", "http-req" }, ja4, 0)
