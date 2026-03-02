-- A Lua script for HAProxy that generates JA4 TLS client fingerprints.
-- Version: v1.0.0

-- This Source Code Form is subject to the terms of the Mozilla Public
-- License, v. 2.0. If a copy of the MPL was not distributed with this
-- file, You can obtain one at https://mozilla.org/MPL/2.0/.

-- JA4 Algorithm: Copyright (c) 2023 FoxIO (BSD 3-Clause License)
-- See https://github.com/FoxIO-LLC/ja4 for algorithm specification

-- Fallback fingerprint used when an error occurs during computation.
local FALLBACK_FINGERPRINT = "t00i000000_000000000000_000000000000"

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

-- Zero-padded 2-digit lookup for cipher/extension counts (0-99).
local PAD2 = {}
for i = 0, 99 do
    PAD2[i] = string.format("%02d", i)
end

-- Compute optional fingerprint variants: ja4_r, ja4_o, ja4_ro
local args = table.pack(...)
local RAW_OUTPUTS = false
local CACHE_CAPACITY = 4096

for i = 1, args.n do
    local arg = args[i]
    if arg == "raw" then
        RAW_OUTPUTS = true
    else
        local n = tonumber(arg)
        if n then
            CACHE_CAPACITY = math.max(0, math.floor(n))
        end
    end
end

local CACHE_ENABLED = CACHE_CAPACITY > 0

-- Per-thread LRU cache. With `lua-load-per-thread`, each HAProxy thread gets
-- its own Lua VM and therefore its own cache instance.
--
-- LRU shape (doubly-linked list + hash table):
--
--   CACHE[key] -> node { key, value, prev, next }
--
--   CACHE_HEAD (most recently used)                    CACHE_TAIL (least recently used)
--              |                                                          |
--              v                                                          v
--         [ MRU ] <-> [ ... ] <-> [ ... ] <-> [ LRU ]
--
-- Access flow:
--   1) cache_get(key): node exists -> move node to head (MRU)
--   2) cache_put(new): insert node at head
--   3) if size > capacity: evict tail node (LRU)
--
-- This gives O(1) average lookup/update/eviction and favors repeated
-- handshakes from similar clients.
local CACHE = {}
local CACHE_HEAD = nil
local CACHE_TAIL = nil
local CACHE_SIZE = 0

local function lru_detach(node)
    if node.prev then
        node.prev.next = node.next
    else
        CACHE_HEAD = node.next
    end

    if node.next then
        node.next.prev = node.prev
    else
        CACHE_TAIL = node.prev
    end

    node.prev = nil
    node.next = nil
end

local function lru_insert_head(node)
    node.prev = nil
    node.next = CACHE_HEAD

    if CACHE_HEAD then
        CACHE_HEAD.prev = node
    else
        CACHE_TAIL = node
    end

    CACHE_HEAD = node
end

local function cache_get(key)
    local node = CACHE[key]
    if not node then
        return nil
    end

    if node ~= CACHE_HEAD then
        lru_detach(node)
        lru_insert_head(node)
    end

    return node.value
end

local function cache_put(key, value)
    local existing = CACHE[key]
    if existing then
        existing.value = value
        if existing ~= CACHE_HEAD then
            lru_detach(existing)
            lru_insert_head(existing)
        end
        return
    end

    local node = { key = key, value = value }
    CACHE[key] = node
    lru_insert_head(node)
    CACHE_SIZE = CACHE_SIZE + 1

    if CACHE_SIZE > CACHE_CAPACITY and CACHE_TAIL then
        local evicted = CACHE_TAIL
        lru_detach(evicted)
        CACHE[evicted.key] = nil
        CACHE_SIZE = CACHE_SIZE - 1
    end
end

local function pack_cache_string(value)
    if value == nil then
        return string.pack(">I4", 0xFFFFFFFF)
    end

    return string.pack(">I4", #value) .. value
end

local function make_cache_key(
    protocol_id,
    has_sni,
    http_version,
    supported_versions,
    alpn_value,
    cipher_bin,
    ext_bin,
    sigalg_bin
)
    return table.concat({
        tostring(protocol_id or -1),
        "|",
        tostring((has_sni == true or has_sni == 1) and 1 or 0),
        "|",
        pack_cache_string(http_version),
        pack_cache_string(supported_versions),
        pack_cache_string(alpn_value),
        pack_cache_string(cipher_bin),
        pack_cache_string(ext_bin),
        pack_cache_string(sigalg_bin),
    })
end

local function sha256_truncated(c, input)
    -- lower() is necessary as txn.c:hex returns uppercase characters
    return string.lower(string.sub(c:hex(c:digest(input, "sha256")), 1, 12))
end

-- `txn` is like context for each TLS handshake. You get `txn.f` fetch methods
-- that return connection data, and `txn.c` converter methods that transform.
-- We pass `1` to some `txn.f` methods to enable GREASE filtering.

-- Benchmarks showed that keeping logic in one function (instead of splitting
-- up into helper functions) improved throughput by ~7-10%.
local function _ja4(txn)
    -- Fetch all TLS inputs once.
    local protocol_id = txn.f:ssl_fc_protocol_hello_id()
    local has_sni = txn.f:ssl_fc_has_sni()
    local http_version = txn.f:req_ver()
    local supported_versions = txn.f:ssl_fc_supported_versions_bin(1)
    local alpn_value = txn.f:ssl_fc_alpn()
    local cipher_bin = txn.f:ssl_fc_cipherlist_bin(1)
    local ext_bin = txn.f:ssl_fc_extlist_bin(1)
    local sigalg_bin = txn.f:ssl_fc_sigalgs_bin(1)

    local cache_key
    if CACHE_ENABLED then
        cache_key = make_cache_key(
            protocol_id,
            has_sni,
            http_version,
            supported_versions,
            alpn_value,
            cipher_bin,
            ext_bin,
            sigalg_bin
        )
        local cached = cache_get(cache_key)
        if cached then
            txn:set_var("txn.ja4", cached.ja4)
            if RAW_OUTPUTS then
                txn:set_var("txn.ja4_r", cached.ja4_r)
                txn:set_var("txn.ja4_o", cached.ja4_o)
                txn:set_var("txn.ja4_ro", cached.ja4_ro)
            end
            return
        end
    end

    --------------------------------------------
    -- Detect protocol (t=TLS, d=DTLS, q=QUIC)
    --------------------------------------------
    local is_dtls = DTLS_VERSIONS[protocol_id]
    local protocol
    if is_dtls then
        protocol = "d"
    else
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
            first_char = string.sub(string.format("%02x", b1), 1, 1)
            last_char = string.sub(string.format("%02x", b2), -1)
        end
        alpn = first_char .. last_char
    end

    ------------------
    -- Parse ciphers
    ------------------
    local ciphers = {}
    local cipher_list_orig = ""
    if cipher_bin and #cipher_bin >= 2 then
        local count = 0
        for i = 1, #cipher_bin - 1, 2 do
            count = count + 1
            local value = string.unpack(">I2", cipher_bin, i)
            local hex = HEX_LOOKUP[value] or string.format("%04x", value)
            ciphers[count] = hex
        end
        if RAW_OUTPUTS then
            cipher_list_orig = table.concat(ciphers, ",")
        end
        table.sort(ciphers)
    end

    ---------------------
    -- Parse extensions
    ---------------------
    local extensions = {}
    local extensions_orig
    if RAW_OUTPUTS then
        extensions_orig = {}
    end
    local extension_count = 0
    if ext_bin and #ext_bin >= 2 then
        local count = 0
        for i = 1, #ext_bin - 1, 2 do
            extension_count = extension_count + 1
            local value = string.unpack(">I2", ext_bin, i)
            local hex = HEX_LOOKUP[value] or string.format("%04x", value)
            if RAW_OUTPUTS then
                extensions_orig[extension_count] = hex
            end
            if not EXCLUDED_EXTENSIONS[value] then
                count = count + 1
                extensions[count] = hex
            end
        end
        table.sort(extensions)
    end

    -------------------------------
    -- Parse signature algorithms
    -------------------------------
    local signature_algorithms = {}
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
    local extension_list_orig
    if RAW_OUTPUTS then
        extension_list_orig = table.concat(extensions_orig, ",")
    end

    -----------------------------------
    -- Prepare JA4_a (various fields)
    -----------------------------------
    -- By default, Haproxy converts bools to ints when passing them to Lua.
    -- One Lua gotcha is that 0 is truthy! HAProxy 3.1 or later can be told
    -- to return bools by setting `tune.lua.bool-sample-conversion normal`.
    -- We handle both cases.
    local fingerprint_prefix = protocol
        .. version
        .. ((has_sni == true or has_sni == 1) and "d" or "i")
        .. PAD2[math.min(#ciphers, 99)]
        .. PAD2[math.min(extension_count, 99)]
        .. alpn

    ----------------------------------------------------
    -- Prepare JA4_b (truncated hash of cipher suites)
    ----------------------------------------------------
    local cipher_hash
    if cipher_list == "" then
        cipher_hash = "000000000000"
    else
        cipher_hash = sha256_truncated(txn.c, cipher_list)
    end

    --------------------------------------------------------------------
    -- Prepare JA4_c (truncated hash of extensions and sig algorithms)
    --------------------------------------------------------------------
    local extension_hash
    if extension_list == "" then
        extension_hash = "000000000000"
    elseif signature_algorithm_list ~= "" then
        local hash_input = extension_list .. "_" .. signature_algorithm_list
        extension_hash = sha256_truncated(txn.c, hash_input)
    else
        extension_hash = sha256_truncated(txn.c, extension_list)
    end

    local cipher_hash_orig, ja4_c_r, ja4_c_o, ja4_c_ro
    if RAW_OUTPUTS then
        if cipher_list_orig == "" then
            cipher_hash_orig = "000000000000"
        else
            cipher_hash_orig = sha256_truncated(txn.c, cipher_list_orig)
        end

        if extension_list_orig == "" then
            ja4_c_o = "000000000000"
            ja4_c_ro = ""
        elseif signature_algorithm_list ~= "" then
            ja4_c_ro = extension_list_orig .. "_" .. signature_algorithm_list
            ja4_c_o = sha256_truncated(txn.c, ja4_c_ro)
        else
            ja4_c_ro = extension_list_orig
            ja4_c_o = sha256_truncated(txn.c, extension_list_orig)
        end

        if extension_list == "" then
            ja4_c_r = ""
        elseif signature_algorithm_list ~= "" then
            ja4_c_r = extension_list .. "_" .. signature_algorithm_list
        else
            ja4_c_r = extension_list
        end
    end

    -------------------------------------
    -- Make accessible to haproxy rules
    -------------------------------------
    local ja4_value = fingerprint_prefix .. "_" .. cipher_hash .. "_" .. extension_hash
    txn:set_var("txn.ja4", ja4_value)

    local ja4_r_value, ja4_o_value, ja4_ro_value
    if RAW_OUTPUTS then
        ja4_r_value = fingerprint_prefix .. "_" .. cipher_list .. "_" .. ja4_c_r
        ja4_o_value = fingerprint_prefix .. "_" .. cipher_hash_orig .. "_" .. ja4_c_o
        ja4_ro_value = fingerprint_prefix .. "_" .. cipher_list_orig .. "_" .. ja4_c_ro

        txn:set_var("txn.ja4_r", ja4_r_value)
        txn:set_var("txn.ja4_o", ja4_o_value)
        txn:set_var("txn.ja4_ro", ja4_ro_value)
    end

    if CACHE_ENABLED and cache_key then
        cache_put(cache_key, {
            ja4 = ja4_value,
            ja4_r = ja4_r_value,
            ja4_o = ja4_o_value,
            ja4_ro = ja4_ro_value,
        })
    end
end

-- Without pcall, an uncaught Lua error would leave txn vars unset. This can
-- lead to HAProxy 50x errors if any downstream rules rely on vars being set.
local function ja4(txn)
    local success, err = pcall(_ja4, txn)
    if not success then
        ---@diagnostic disable-next-line: redundant-parameter
        core.Warning("ja4.lua: fingerprint failed: " .. tostring(err))
        txn:set_var("txn.ja4", FALLBACK_FINGERPRINT)
        if RAW_OUTPUTS then
            txn:set_var("txn.ja4_r", FALLBACK_FINGERPRINT)
            txn:set_var("txn.ja4_o", FALLBACK_FINGERPRINT)
            txn:set_var("txn.ja4_ro", FALLBACK_FINGERPRINT)
        end
    end
end

-- core.register_action(name, actions, func, nb_args)
--   name    : Action name, invoked as `lua.<name>` in HAProxy config
--   actions : List of HAProxy directives where this action can be used (eg, http-request)
--   func    : The Lua function to call
--   nb_args : Number of additional arguments the function accepts (default: 0)
---@diagnostic disable-next-line: redundant-parameter
core.register_action("ja4", { "tcp-req", "http-req" }, ja4, 0)
