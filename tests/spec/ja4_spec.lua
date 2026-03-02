describe("JA4 fingerprinting", function()
    local mock_txn = require("helpers.mock_txn")

    -- Mock HAProxy's global `core` object. In real HAProxy, core.register_action()
    -- registers a Lua function to be callable from HAProxy configuration. Here we
    -- intercept those registrations and store them in `registered_actions` so our
    -- tests can call them directly without needing a real HAProxy environment.
    local registered_actions = {}
    _G.core = {
        register_action = function(name, _, func)
            registered_actions[name] = func
        end,
        Warning = function() end, -- no-op for tests
    }

    dofile("ja4.lua")

    local ja4 = registered_actions.ja4

    describe("empty cipher list", function()
        it("has cipher count 00 and ja4_b 000000000000", function()
            local txn = mock_txn.create({ cipherlist_bin = "" })
            ja4(txn)
            local fp = txn.vars["txn.ja4"]

            assert.equal("00", fp:sub(5, 6))
            assert.equal("000000000000", fp:match("_([^_]+)_"))
        end)
    end)

    describe("QUIC protocol", function()
        it("detects QUIC when HTTP version is 3.x", function()
            local txn = mock_txn.create({ req_ver = "3.0" })
            ja4(txn)
            local fp = txn.vars["txn.ja4"]

            assert.equal("q", fp:sub(1, 1))
        end)
    end)

    describe("DTLS protocol", function()
        it("detects DTLS 1.0 (0xFEFF)", function()
            local txn = mock_txn.create({ protocol_hello_id = 0xFEFF })
            ja4(txn)
            local fp = txn.vars["txn.ja4"]

            assert.equal("d", fp:sub(1, 1))
            assert.equal("d1", fp:sub(2, 3))
        end)

        it("detects DTLS 1.2 (0xFEFD)", function()
            local txn = mock_txn.create({ protocol_hello_id = 0xFEFD })
            ja4(txn)
            local fp = txn.vars["txn.ja4"]

            assert.equal("d", fp:sub(1, 1))
            assert.equal("d2", fp:sub(2, 3))
        end)

        it("detects DTLS 1.3 (0xFEFC)", function()
            local txn = mock_txn.create({ protocol_hello_id = 0xFEFC })
            ja4(txn)
            local fp = txn.vars["txn.ja4"]

            assert.equal("d", fp:sub(1, 1))
            assert.equal("d3", fp:sub(2, 3))
        end)
    end)

    describe("unknown TLS version", function()
        it("returns '00' for unrecognized protocol version", function()
            local txn = mock_txn.create({ protocol_hello_id = 0xFFFF })
            ja4(txn)
            local fp = txn.vars["txn.ja4"]

            assert.equal("00", fp:sub(2, 3))
        end)
    end)

    describe("TLS version from supported_versions", function()
        it("selects highest TLS version when multiple are present", function()
            -- TLS 1.2 (0x0303) and TLS 1.3 (0x0304)
            -- Higher numeric value means newer protocol.
            local txn = mock_txn.create({
                supported_versions_bin = "\x03\x03\x03\x04",
                protocol_hello_id = 0x0303, -- fallback
            })
            ja4(txn)
            local fp = txn.vars["txn.ja4"]

            assert.equal("13", fp:sub(2, 3))
        end)

        it("selects highest DTLS version when multiple are present", function()
            -- DTLS 1.2 (0xFEFD) and DTLS 1.3 (0xFEFC)
            -- IMPORTANT: **LOWER** numeric value means newer protocol!
            local txn = mock_txn.create({
                supported_versions_bin = "\xFE\xFD\xFE\xFC",
                protocol_hello_id = 0xFEFD, -- fallback
            })
            ja4(txn)
            local fp = txn.vars["txn.ja4"]

            assert.equal("d3", fp:sub(2, 3))
        end)
    end)

    describe("empty ALPN", function()
        it("returns '00' when ALPN is empty string", function()
            local txn = mock_txn.create({ alpn = "" })
            ja4(txn)
            local fp = txn.vars["txn.ja4"]

            assert.equal("00", fp:sub(9, 10))
        end)
    end)

    describe("extension hash (JA4_c)", function()
        it("does not include underscore when sigalgs is empty", function()
            local txn = mock_txn.create({
                extlist_bin = "\x00\x05\x00\x0a", -- extensions 0005, 000a
                sigalgs_bin = "",
            })
            ja4(txn)

            -- echo -n '0005,000a' | openssl dgst -sha256 -r | head -c12
            assert.equal("t12i000200_000000000000_ecbe99380d04", txn.vars["txn.ja4"])
        end)

        it("includes underscore when both extensions and sigalgs are present", function()
            local txn = mock_txn.create({
                extlist_bin = "\x00\x05\x00\x0a", -- extensions 0005, 000a
                sigalgs_bin = "\x04\x03\x05\x03", -- sigalgs 0403, 0503
            })
            ja4(txn)

            -- echo -n '0005,000a_0403,0503' | openssl dgst -sha256 -r | head -c12
            assert.equal("t12i000200_000000000000_71e0d6e28c41", txn.vars["txn.ja4"])
        end)

        it("returns 000000000000 when only SNI and ALPN extensions present", function()
            local txn = mock_txn.create({
                extlist_bin = "\x00\x00\x00\x10", -- only SNI (0000) and ALPN (0010)
                sigalgs_bin = "\x04\x03\x05\x03", -- non-empty sig algorithms
            })
            ja4(txn)

            assert.equal("t12i000200_000000000000_000000000000", txn.vars["txn.ja4"])
        end)
    end)

    describe("ALPN parsing", function()
        it("returns 'h2' for HTTP/2 ALPN", function()
            local txn = mock_txn.create({ alpn = "h2" })
            ja4(txn)
            local fp = txn.vars["txn.ja4"]

            assert.equal("h2", fp:sub(9, 10))
        end)

        it("returns 'h1' for HTTP/1.1 ALPN", function()
            local txn = mock_txn.create({ alpn = "http/1.1" })
            ja4(txn)
            local fp = txn.vars["txn.ja4"]

            assert.equal("h1", fp:sub(9, 10))
        end)

        it("returns 'ab' for single non-alnum byte 0xAB", function()
            local txn = mock_txn.create({ alpn = "\xab" })
            ja4(txn)
            local fp = txn.vars["txn.ja4"]

            assert.equal("ab", fp:sub(9, 10))
        end)

        it("returns 'ad' for two non-alnum bytes 0xAB 0xCD", function()
            local txn = mock_txn.create({ alpn = "\xab\xcd" })
            ja4(txn)
            local fp = txn.vars["txn.ja4"]

            assert.equal("ad", fp:sub(9, 10))
        end)

        it("returns '3b' for 0x30 0xAB (first alnum, last non-alnum)", function()
            local txn = mock_txn.create({ alpn = "\x30\xab" })
            ja4(txn)
            local fp = txn.vars["txn.ja4"]

            assert.equal("3b", fp:sub(9, 10))
        end)

        it("returns '01' for 0x30 0xAB 0xCD 0x31 (both ends alnum)", function()
            local txn = mock_txn.create({ alpn = "\x30\xab\xcd\x31" })
            ja4(txn)
            local fp = txn.vars["txn.ja4"]

            assert.equal("01", fp:sub(9, 10))
        end)

        it("returns '3d' for 0x30 0x31 0xAB 0xCD (last non-alnum)", function()
            local txn = mock_txn.create({ alpn = "\x30\x31\xab\xcd" })
            ja4(txn)
            local fp = txn.vars["txn.ja4"]

            assert.equal("3d", fp:sub(9, 10))
        end)

        it("returns 'xx' for single alphanumeric char 'x'", function()
            local txn = mock_txn.create({ alpn = "x" })
            ja4(txn)
            local fp = txn.vars["txn.ja4"]

            assert.equal("xx", fp:sub(9, 10))
        end)

        it("returns '09' for single non-alnum byte 0x09", function()
            local txn = mock_txn.create({ alpn = "\x09" })
            ja4(txn)
            local fp = txn.vars["txn.ja4"]

            assert.equal("09", fp:sub(9, 10))
        end)
    end)

    describe("SNI detection", function()
        it("returns 'd' when SNI is present (domain)", function()
            local txn = mock_txn.create({ has_sni = true })
            ja4(txn)
            local fp = txn.vars["txn.ja4"]

            assert.equal("d", fp:sub(4, 4))
        end)

        it("returns 'i' when SNI is absent (IP address)", function()
            local txn = mock_txn.create({ has_sni = false })
            ja4(txn)
            local fp = txn.vars["txn.ja4"]

            assert.equal("i", fp:sub(4, 4))
        end)
    end)

    describe("cipher count capping", function()
        it("caps cipher count at 99 when more than 99 ciphers present", function()
            local ciphers = {}
            for i = 1, 111 do
                ciphers[#ciphers + 1] = string.char(math.floor(i / 256), i % 256)
            end
            local txn = mock_txn.create({ cipherlist_bin = table.concat(ciphers) })
            ja4(txn)
            local fp = txn.vars["txn.ja4"]

            assert.equal("99", fp:sub(5, 6))
        end)
    end)

    describe("extension count capping", function()
        it("caps extension count at 99 when more than 99 extensions present", function()
            local extensions = {}
            for i = 1, 111 do
                local val = i
                extensions[#extensions + 1] = string.char(math.floor(val / 256), val % 256)
            end
            local txn = mock_txn.create({ extlist_bin = table.concat(extensions) })
            ja4(txn)
            local fp = txn.vars["txn.ja4"]

            assert.equal("99", fp:sub(7, 8))
        end)
    end)

    describe("cache", function()
        it("reuses result for identical input", function()
            local digest_calls = 0
            local txn = mock_txn.create({
                cipherlist_bin = "\x00\x2f\x00\x35",
                extlist_bin = "\x00\x05\x00\x0a",
                sigalgs_bin = "\x04\x03\x05\x03",
                has_sni = true,
                alpn = "h2",
            })

            local digest = txn.c.digest
            txn.c.digest = function(self, data, algorithm)
                digest_calls = digest_calls + 1
                return digest(self, data, algorithm)
            end

            ja4(txn)
            assert.equal(2, digest_calls)

            ja4(txn)
            assert.equal(2, digest_calls)
        end)

        it("does not reuse result when input changes", function()
            local digest_calls = 0
            local digest

            local txn1 = mock_txn.create({
                cipherlist_bin = "\x13\x01\x13\x02",
                extlist_bin = "\x44\x69\xff\x01",
                sigalgs_bin = "\x08\x04\x08\x05",
                has_sni = true,
                alpn = "aa",
            })
            digest = txn1.c.digest
            txn1.c.digest = function(self, data, algorithm)
                digest_calls = digest_calls + 1
                return digest(self, data, algorithm)
            end
            ja4(txn1)

            local txn2 = mock_txn.create({
                cipherlist_bin = "\x13\x01\x13\x02",
                extlist_bin = "\x44\x69\xff\x01",
                sigalgs_bin = "\x08\x04\x08\x05",
                has_sni = true,
                alpn = "ab",
            })
            digest = txn2.c.digest
            txn2.c.digest = function(self, data, algorithm)
                digest_calls = digest_calls + 1
                return digest(self, data, algorithm)
            end
            ja4(txn2)

            assert.equal(4, digest_calls)
        end)
    end)

    -- HAProxy catches Lua errors and continues processing (returns ACT_RET_CONT),
    -- so errors don't cause HTTP 500 responses unless a subsequent rule depends on
    -- any output vars being non-nil. In our case, we ensure that output vars are
    -- always set to the fallback fingerprint.
    describe("error handling", function()
        it("sets fallback fingerprint when ssl_fc_protocol_hello_id errors", function()
            local txn = mock_txn.create_with_error({ error_in = "protocol_hello_id" })
            ja4(txn)
            local fp = txn.vars["txn.ja4"]

            assert.equal("t00i000000_000000000000_000000000000", fp)
        end)

        it("sets fallback fingerprint when ssl_fc_cipherlist_bin errors", function()
            local txn = mock_txn.create_with_error({ error_in = "cipherlist_bin" })
            ja4(txn)
            local fp = txn.vars["txn.ja4"]

            assert.equal("t00i000000_000000000000_000000000000", fp)
        end)

        it("sets fallback fingerprint when digest converter errors", function()
            local txn = mock_txn.create_with_error({ error_in = "digest" })
            ja4(txn)
            local fp = txn.vars["txn.ja4"]

            assert.equal("t00i000000_000000000000_000000000000", fp)
        end)
    end)
end)
