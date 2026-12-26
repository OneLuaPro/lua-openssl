local lu = require("luaunit")
local openssl = require("openssl")
local pkey = openssl.pkey
local unpack = unpack or table.unpack
local helper = require("helper")

local _, _, opensslv = openssl.version(true)
if opensslv <= 0x3000a000 or helper.libressl then
  print("SKIP SM2")
  return
end

TestSM2 = {}

function TestSM2:TestSM2()
  local nec = { "ec", "SM2" }

  local ec = pkey.new(unpack(nec))
  local t = ec:parse()
  if helper.openssl3 then
    lu.assertEquals(t.type, "SM2")
    t = t.sm2:parse(true) --make basic table
  else
    lu.assertEquals(t.type, "EC")
    t = t.ec:parse(true) --make basic table
  end
  lu.assertEquals(type(t.curve_name), "number")
  lu.assertStrContains(t.x.version, "bn library")
  lu.assertStrContains(t.y.version, "bn library")
  lu.assertStrContains(t.d.version, "bn library")

  local k1 = pkey.get_public(ec)
  assert(not k1:is_private())
  t = k1:parse()
  assert(not k1:missing_paramaters())
  assert(t.bits == 256)
  assert(t.type == (helper.openssl3 and "SM2" or "EC"), t.type)
  assert(t.size == 72)
  local r = helper.openssl3 and t.sm2 or t.ec
  t = r:parse(true) --make basic table
  lu.assertEquals(type(t.curve_name), "number")
  lu.assertStrContains(t.x.version, "bn library")
  lu.assertStrContains(t.y.version, "bn library")
  lu.assertEquals(t.d, nil)
  t = r:parse()
  lu.assertStrContains(tostring(t.pub_key), "openssl.ec_point")
  lu.assertStrContains(tostring(t.group), "openssl.ec_group")
  local x, y = t.group:affine_coordinates(t.pub_key)
  lu.assertStrContains(x.version, "bn library")
  lu.assertStrContains(y.version, "bn library")
  local ec2p = {
    alg = "ec",
    ec_name = t.group:parse().curve_name,
    x = x,
    y = y,
  }
  local ec2 = pkey.new(ec2p)
  assert(not ec2:is_private())

  t = ec:parse()
  t = helper.openssl3 and t.sm2 or t.ec
  ec2p.d = t:parse().priv_key
  local ec2priv = pkey.new(ec2p)
  assert(ec2priv:is_private())

  nec = { "ec", "SM2" }
  local key1 = pkey.new(unpack(nec))
  local key2 = pkey.new(unpack(nec))
  local ec1
  if helper.openssl3 then
    ec1 = key1:parse().sm2
    ec2 = key2:parse().sm2
  else
    ec1 = key1:parse().ec
    ec2 = key2:parse().ec
  end
  local secret1 = ec1:compute_key(ec2)
  local secret2 = ec2:compute_key(ec1)
  assert(secret1 == secret2)

  local pub1 = pkey.get_public(key1)
  local pub2 = pkey.get_public(key2)
  if helper.openssl3 then
    pub1 = pub1:parse().sm2
    pub2 = pub2:parse().sm2
  else
    pub1 = pub1:parse().ec
    pub2 = pub2:parse().ec
  end

  secret1 = ec1:compute_key(pub2)
  secret2 = ec2:compute_key(pub1)
  assert(secret1 == secret2)
end

function TestSM2:TestSM2_SignVerify()
  local nec = { "ec", "SM2" }
  local pri = pkey.new(unpack(nec))
  local pub = pri:get_public()
  local msg = openssl.random(33)

  local sig
  if not helper.openssl3 then
    sig = assert(pri:sign(msg, "sha256"))
    assert(pub:verify(msg, sig, "sha256"))
  end

  if pri.as_sm2 then
    -- OpenSSL v1.1.1
    assert(pri:as_sm2())
    assert(pub:as_sm2())
  end

  sig = assert(pri:sign(msg, "sm3"))
  assert(pub:verify(msg, sig, "sm3"))
end

function TestSM2:TestSM2_EncryptDecrypt()
  local pri = pkey.new("ec", "SM2")
  local pub = pri:get_public()
  for _, n in ipairs{ 16, 32, 200 } do
    local msg = openssl.random(n)
    local ct = assert(pub:encrypt(msg)) -- before the fix: bad argument #1
    assert(#ct > 72, "SM2 ciphertext must not be bounded by EVP_PKEY_size (72)")
    lu.assertEquals(msg, pri:decrypt(ct))
  end
  -- pkey.encrypt/pkey.decrypt are the very same C functions
  local msg = openssl.random(16)
  local ct = assert(pkey.encrypt(pub, msg))
  assert(#ct > 72)
  lu.assertEquals(msg, pkey.decrypt(pri, ct))
  -- a second key must not be able to open it
  lu.assertNil(pkey.new("ec", "SM2"):decrypt(pub:encrypt("x")))
  openssl.clear_error() -- the refused decryptions above leave entries behind
end

function TestSM2:TestSM2_EncryptDecryptCtx()
  local pri = pkey.new("ec", "SM2")
  local pub = pri:get_public()
  local msg = openssl.random(32)

  -- pkey:ctx() used to be gated on RSA as well
  local ct = assert(pub:ctx():encrypt_init():encrypt(msg))
  assert(#ct > 72)
  lu.assertEquals(msg, pri:ctx():decrypt_init():decrypt(ct))

  -- the padding argument is RSA-only, the SM2 path must ignore it
  lu.assertEquals(msg, pri:decrypt(pub:encrypt(msg, "pkcs1"), "pkcs1"))

  -- input that is not an SM2 ciphertext answers nil, not an error
  lu.assertNil(pri:decrypt("not a ciphertext"))
  openssl.clear_error()
end

-- A key read back from DER/PEM without a type hint is *provider-native*:
-- EVP_PKEY_id() is -1 and EVP_PKEY_base_id() is EVP_PKEY_NONE(0), so the NID
-- cannot say "SM2" and openssl_pkey_is_sm2() used to answer 0 for it.  Three
-- things then took the non-SM2 path silently: pkey:ctx()/encrypt()/decrypt()
-- refused the key, EVP_PKEY_CTX_set1_id() was never called (a custom SM2 user
-- id was dropped -- signing with one id verified with another), and the
-- default digest for signing stayed sha256 instead of SM3.
function TestSM2:TestSM2_ProviderNativeKey()
  local pri_gen = pkey.new("ec", "SM2")
  local pub_spki = pri_gen:get_public():export("der")
  local pri_pem = pri_gen:export("pem")

  local pri = assert(pkey.read(pri_pem, true, "pem"))       -- no type hint
  local pub = assert(pkey.read(pub_spki, false, "der"))

  -- 1. the encrypt/decrypt/ctx gate
  local msg = openssl.random(32)
  local ct = assert(pub:encrypt(msg))
  lu.assertEquals(msg, pri:decrypt(ct))
  lu.assertEquals(msg, pri:ctx():decrypt_init():decrypt(pub:ctx():encrypt_init():encrypt(msg)))

  -- 2. a custom user id reaches EVP_PKEY_CTX_set1_id
  local sig = assert(pri:sign("abc", "sm3", "alice"))
  lu.assertTrue(pub:verify("abc", sig, "sm3", "alice"), "custom userId must verify")
  lu.assertFalse(pub:verify("abc", sig, "sm3", "bob"), "a different userId must not verify")
  lu.assertFalse(pub:verify("abc", sig, "sm3"), "the default ZA id must not verify either")

  -- 3. signing with no digest named picks SM3 (the old answer was sha256)
  local sig2 = assert(pri:sign("abc"))
  lu.assertTrue(pub:verify("abc", sig2, "sm3", "1234567812345678"))

  openssl.clear_error()
end
