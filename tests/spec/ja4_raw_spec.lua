describe("JA4 raw fingerprinting", function()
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

    -- Load ja4.lua with "raw" argument to enable ja4_r, ja4_o, ja4_ro.
    assert(loadfile("ja4.lua"))("raw")

    local ja4 = registered_actions.ja4

    local function create_txn()
        return mock_txn.create({
            protocol_hello_id = 0x0303,
            supported_versions_bin = "\x03\x04",
            has_sni = true,
            alpn = "h2",
            cipherlist_bin = "\xc0\x2f\xcc\xa8\x00\x2f\x00\x35",
            extlist_bin = "\x00\x00\xff\x01\x00\x0a\x00\x10\x00\x05\x44\x69",
            sigalgs_bin = "\x04\x03\x08\x04\x08\x06\x06\x01",
        })
    end

    describe("ja4", function()
        it("is still correct in raw mode", function()
            local txn = create_txn()
            ja4(txn)

            -- echo -n '002f,0035,c02f,cca8' | openssl dgst -sha256 -r | head -c12
            -- echo -n '0005,000a,4469,ff01_0403,0804,0806,0601' | openssl dgst -sha256 -r | head -c12
            assert.equal("t13d0406h2_3a533397b8f7_3ceb5ea1a6ff", txn.vars["txn.ja4"])
        end)
    end)

    describe("ja4_r", function()
        it("produces sorted ciphers+extensions (excluding SNI/ALPN) with sigalgs", function()
            local txn = create_txn()
            ja4(txn)

            assert.equal(
                "t13d0406h2_002f,0035,c02f,cca8_0005,000a,4469,ff01_0403,0804,0806,0601",
                txn.vars["txn.ja4_r"]
            )
        end)
    end)

    describe("ja4_o", function()
        it("hashes unsorted ciphers+extensions (including SNI/ALPN) with sigalgs", function()
            local txn = create_txn()
            ja4(txn)

            -- echo -n 'c02f,cca8,002f,0035' | openssl dgst -sha256 -r | head -c12
            -- echo -n '0000,ff01,000a,0010,0005,4469_0403,0804,0806,0601' | openssl dgst -sha256 -r | head -c12
            assert.equal("t13d0406h2_d3d44e45f89a_ce448a0c7281", txn.vars["txn.ja4_o"])
        end)
    end)

    describe("ja4_ro", function()
        it("produces unsorted ciphers+extensions (including SNI/ALPN) with sigalgs", function()
            local txn = create_txn()
            ja4(txn)

            assert.equal(
                "t13d0406h2_c02f,cca8,002f,0035_0000,ff01,000a,0010,0005,4469_0403,0804,0806,0601",
                txn.vars["txn.ja4_ro"]
            )
        end)
    end)

    describe("empty ciphers and extensions", function()
        it("returns empty raw values and 000000000000 hashes", function()
            local txn = mock_txn.create({ cipherlist_bin = "", extlist_bin = "" })
            ja4(txn)

            assert.equal("t12i000000_000000000000_000000000000", txn.vars["txn.ja4"])
            assert.equal("t12i000000__", txn.vars["txn.ja4_r"])
            assert.equal("t12i000000_000000000000_000000000000", txn.vars["txn.ja4_o"])
            assert.equal("t12i000000__", txn.vars["txn.ja4_ro"])
        end)
    end)

    describe("extensions without signature algorithms", function()
        it("omits sigalg underscore in raw outputs and hashes extensions only", function()
            local txn = mock_txn.create({
                has_sni = true,
                alpn = "h2",
                cipherlist_bin = "\x00\x35\x00\x2f",
                extlist_bin = "\x00\x0a\x00\x05",
                sigalgs_bin = "",
            })
            ja4(txn)

            -- echo -n '002f,0035' | openssl dgst -sha256 -r | head -c12
            -- echo -n '0005,000a' | openssl dgst -sha256 -r | head -c12
            assert.equal("t12d0202h2_f54dd463d39b_ecbe99380d04", txn.vars["txn.ja4"])

            assert.equal("t12d0202h2_002f,0035_0005,000a", txn.vars["txn.ja4_r"])

            -- echo -n '0035,002f' | openssl dgst -sha256 -r | head -c12
            -- echo -n '000a,0005' | openssl dgst -sha256 -r | head -c12
            assert.equal("t12d0202h2_35b31f069399_ace1b77231e2", txn.vars["txn.ja4_o"])

            assert.equal("t12d0202h2_0035,002f_000a,0005", txn.vars["txn.ja4_ro"])
        end)
    end)

    describe("empty ciphers with non-empty extensions", function()
        it("returns empty cipher raw value with hashed/raw extensions", function()
            local txn = mock_txn.create({
                cipherlist_bin = "",
                extlist_bin = "\x00\x0a\x00\x05",
                sigalgs_bin = "",
            })
            ja4(txn)

            -- echo -n '0005,000a' | openssl dgst -sha256 -r | head -c12
            assert.equal("t12i000200_000000000000_ecbe99380d04", txn.vars["txn.ja4"])

            assert.equal("t12i000200__0005,000a", txn.vars["txn.ja4_r"])

            -- echo -n '000a,0005' | openssl dgst -sha256 -r | head -c12
            assert.equal("t12i000200_000000000000_ace1b77231e2", txn.vars["txn.ja4_o"])

            assert.equal("t12i000200__000a,0005", txn.vars["txn.ja4_ro"])
        end)
    end)

    describe("extensions that are only SNI and ALPN", function()
        it("has empty sorted extensions but non-empty original extensions", function()
            local txn = mock_txn.create({
                has_sni = true,
                alpn = "h2",
                cipherlist_bin = "\x00\x2f",
                extlist_bin = "\x00\x00\x00\x10", -- only SNI + ALPN
                sigalgs_bin = "\x04\x03",
            })
            ja4(txn)

            -- echo -n '002f' | openssl dgst -sha256 -r | head -c12
            assert.equal("t12d0102h2_ba72b8082249_000000000000", txn.vars["txn.ja4"])

            assert.equal("t12d0102h2_002f_", txn.vars["txn.ja4_r"])

            -- echo -n '0000,0010_0403' | openssl dgst -sha256 -r | head -c12
            assert.equal("t12d0102h2_ba72b8082249_5b84b6d11a3b", txn.vars["txn.ja4_o"])

            assert.equal("t12d0102h2_002f_0000,0010_0403", txn.vars["txn.ja4_ro"])
        end)
    end)

    describe("non-empty ciphers with empty extensions", function()
        it("returns cipher raw values with empty extension portion", function()
            local txn = mock_txn.create({
                cipherlist_bin = "\x00\x35\x00\x2f",
                extlist_bin = "",
                sigalgs_bin = "",
            })
            ja4(txn)

            -- echo -n '002f,0035' | openssl dgst -sha256 -r | head -c12
            assert.equal("t12i020000_f54dd463d39b_000000000000", txn.vars["txn.ja4"])

            assert.equal("t12i020000_002f,0035_", txn.vars["txn.ja4_r"])

            -- echo -n '0035,002f' | openssl dgst -sha256 -r | head -c12
            assert.equal("t12i020000_35b31f069399_000000000000", txn.vars["txn.ja4_o"])

            assert.equal("t12i020000_0035,002f_", txn.vars["txn.ja4_ro"])
        end)
    end)

    describe("error handling", function()
        it("sets fallback fingerprint for all raw vars on error", function()
            local txn = mock_txn.create_with_error({ error_in = "protocol_hello_id" })
            ja4(txn)

            local fallback = "t00i000000_000000000000_000000000000"
            assert.equal(fallback, txn.vars["txn.ja4"])
            assert.equal(fallback, txn.vars["txn.ja4_r"])
            assert.equal(fallback, txn.vars["txn.ja4_o"])
            assert.equal(fallback, txn.vars["txn.ja4_ro"])
        end)
    end)
end)
