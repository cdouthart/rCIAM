import crypto from "node:crypto";

export const FT_M2M_JWT_KEY = Object.freeze({
  kid: "ft-m2m-jwt-ed25519-1",
  alg: "EdDSA",
  publicJwk: Object.freeze({
    kty: "OKP",
    crv: "Ed25519",
    use: "sig",
    alg: "EdDSA",
    kid: "ft-m2m-jwt-ed25519-1",
    x: "EhFPIDbAlBlFWlnk38NND0p5psfHooXb7XWkixtF3kI",
  }),
  privateKeyPem:
    "-----BEGIN PRIVATE KEY-----\n" +
    "MC4CAQAwBQYDK2VwBCIEIPKVEjy17f1yPBUWzBsxvH/zm1/4gz+rgsLah9pkn3Mz\n" +
    "-----END PRIVATE KEY-----\n",
});

export function base64UrlEncode(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(input, "utf8");
  return buf.toString("base64url");
}

export function base64UrlDecode(str) {
  return Buffer.from(str, "base64url");
}

export function randomToken(byteLength = 24) {
  return crypto.randomBytes(byteLength).toString("base64url");
}

export function generatePkce() {
  const verifier = crypto.randomBytes(32).toString("base64url");
  const challenge = crypto
    .createHash("sha256")
    .update(verifier, "ascii")
    .digest("base64url");
  return { verifier, challenge, method: "S256" };
}

export function decodeBase32(base32) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const cleaned = String(base32)
    .toUpperCase()
    .replace(/[\s=-]+/g, "");
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of cleaned) {
    const idx = alphabet.indexOf(ch);
    if (idx === -1) {
      throw new Error(`Invalid base32 character: ${ch}`);
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

export function generateTotp(
  base32Secret,
  { timestampMs = Date.now(), period = 30, digits = 6, offsetSteps = 0 } = {},
) {
  const key = decodeBase32(base32Secret);
  const step = Math.floor(timestampMs / 1000 / period) + offsetSteps;
  const counterBuf = Buffer.alloc(8);
  counterBuf.writeBigUInt64BE(BigInt(step));

  const hmac = crypto.createHmac("sha1", key).update(counterBuf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binary =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);

  const mod = 10 ** digits;
  return String(binary % mod).padStart(digits, "0");
}

export function decodeJwt(token) {
  const parts = String(token).split(".");
  if (parts.length !== 3) {
    throw new Error(`Expected 3-part compact JWS, got ${parts.length} parts`);
  }
  const header = JSON.parse(base64UrlDecode(parts[0]).toString("utf8"));
  const payload = JSON.parse(base64UrlDecode(parts[1]).toString("utf8"));
  return {
    header,
    payload,
    signingInput: `${parts[0]}.${parts[1]}`,
    signature: base64UrlDecode(parts[2]),
  };
}

function toPrivateKeyObject(privateKey) {
  if (typeof privateKey === "string") {
    return crypto.createPrivateKey(privateKey);
  }
  return privateKey;
}

export function generateEd25519Keypair(kid = `ed25519-${crypto.randomUUID()}`) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const jwk = publicKey.export({ format: "jwk" });
  return {
    kid,
    alg: "EdDSA",
    publicJwk: {
      ...jwk,
      use: "sig",
      alg: "EdDSA",
      kid,
    },
    privateKey,
    privateKeyPem: privateKey.export({ format: "pem", type: "pkcs8" }),
  };
}

export function generateEs256Keypair(kid = `es256-${crypto.randomUUID()}`) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", {
    namedCurve: "P-256",
  });
  const jwk = publicKey.export({ format: "jwk" });
  return {
    kid,
    alg: "ES256",
    publicJwk: {
      ...jwk,
      use: "sig",
      alg: "ES256",
      kid,
    },
    privateKey,
    privateKeyPem: privateKey.export({ format: "pem", type: "pkcs8" }),
  };
}

export function signJwt({ header, payload, privateKey }) {
  const alg = header?.alg;
  if (!alg) {
    throw new Error("signJwt requires header.alg");
  }
  const keyObj = toPrivateKeyObject(privateKey);
  const hB64 = base64UrlEncode(JSON.stringify(header));
  const pB64 = base64UrlEncode(JSON.stringify(payload));
  const signingInput = `${hB64}.${pB64}`;

  let sig;
  if (alg === "EdDSA") {
    sig = crypto.sign(null, Buffer.from(signingInput, "ascii"), keyObj);
  } else if (alg === "ES256") {
    sig = crypto.sign("sha256", Buffer.from(signingInput, "ascii"), {
      key: keyObj,
      dsaEncoding: "ieee-p1363",
    });
  } else if (alg === "RS256") {
    sig = crypto.sign("sha256", Buffer.from(signingInput, "ascii"), keyObj);
  } else {
    throw new Error(`Unsupported JWS alg: ${alg}`);
  }

  return `${signingInput}.${base64UrlEncode(sig)}`;
}

export function buildClientAssertion({
  clientId,
  audience,
  privateKey = FT_M2M_JWT_KEY.privateKeyPem,
  kid = FT_M2M_JWT_KEY.kid,
  alg = FT_M2M_JWT_KEY.alg,
  issuer = clientId,
  subject = clientId,
  jti = crypto.randomUUID(),
  ttlSecs = 60,
}) {
  const now = Math.floor(Date.now() / 1000);
  const header = { alg, typ: "JWT" };
  if (kid) header.kid = kid;
  const payload = {
    iss: issuer,
    sub: subject,
    aud: audience,
    iat: now,
    exp: now + ttlSecs,
    jti,
  };
  return signJwt({ header, payload, privateKey });
}

export function computeJwkThumbprint(jwk) {
  if (!jwk || typeof jwk !== "object") {
    throw new Error("computeJwkThumbprint requires a JWK object");
  }
  let canonical;
  switch (jwk.kty) {
    case "OKP":
      canonical = { crv: jwk.crv, kty: "OKP", x: jwk.x };
      break;
    case "EC":
      canonical = { crv: jwk.crv, kty: "EC", x: jwk.x, y: jwk.y };
      break;
    case "RSA":
      canonical = { e: jwk.e, kty: "RSA", n: jwk.n };
      break;
    case "AKP":
      canonical = { alg: jwk.alg, kty: "AKP", pub: jwk.pub };
      break;
    default:
      throw new Error(`Unsupported JWK kty for thumbprint: ${jwk.kty}`);
  }
  const digest = crypto
    .createHash("sha256")
    .update(JSON.stringify(canonical), "utf8")
    .digest();
  return base64UrlEncode(digest);
}

export function computeAth(accessToken) {
  return base64UrlEncode(
    crypto.createHash("sha256").update(accessToken, "ascii").digest(),
  );
}

export function buildDpopProof({
  htm,
  htu,
  privateKey,
  publicJwk,
  alg = publicJwk?.alg || (publicJwk?.kty === "OKP" ? "EdDSA" : "ES256"),
  jti = crypto.randomUUID(),
  ath,
  nonce,
  iat = Math.floor(Date.now() / 1000),
}) {
  const cleanJwk = { ...publicJwk };
  delete cleanJwk.d;
  delete cleanJwk.p;
  delete cleanJwk.q;
  delete cleanJwk.dp;
  delete cleanJwk.dq;
  delete cleanJwk.qi;
  delete cleanJwk.oth;

  const header = {
    typ: "dpop+jwt",
    alg,
    jwk: cleanJwk,
  };
  const payload = {
    jti,
    htm: String(htm).toUpperCase(),
    htu,
    iat,
  };
  if (ath !== undefined) payload.ath = ath;
  if (nonce !== undefined) payload.nonce = nonce;

  return signJwt({ header, payload, privateKey });
}

export function verifyJwtWithJwks(
  token,
  jwksOrKeys,
  { issuer, audience, subject, clockToleranceSecs = 60 } = {},
) {
  const { header, payload, signingInput, signature } = decodeJwt(token);
  const keys = Array.isArray(jwksOrKeys) ? jwksOrKeys : jwksOrKeys?.keys || [];
  if (!keys.length) {
    throw new Error("JWKS contains no keys");
  }

  let jwk;
  if (header.kid) {
    jwk = keys.find((k) => k.kid === header.kid);
  } else if (keys.length === 1) {
    jwk = keys[0];
  }
  if (!jwk) {
    throw new Error(`No matching JWK found for kid=${header.kid ?? "<none>"}`);
  }

  const pubKey = crypto.createPublicKey({ key: jwk, format: "jwk" });
  const data = Buffer.from(signingInput, "ascii");
  let verified = false;
  if (header.alg === "EdDSA") {
    verified = crypto.verify(null, data, pubKey, signature);
  } else if (header.alg === "ES256") {
    verified = crypto.verify(
      "sha256",
      data,
      { key: pubKey, dsaEncoding: "ieee-p1363" },
      signature,
    );
  } else if (header.alg === "RS256") {
    verified = crypto.verify("sha256", data, pubKey, signature);
  } else {
    throw new Error(`Unsupported JWT verification alg: ${header.alg}`);
  }

  if (!verified) {
    throw new Error("JWT signature verification failed");
  }

  const now = Math.floor(Date.now() / 1000);
  if (
    typeof payload.exp === "number" &&
    now > payload.exp + clockToleranceSecs
  ) {
    throw new Error(`JWT expired at ${payload.exp} (now=${now})`);
  }
  if (
    typeof payload.nbf === "number" &&
    now + clockToleranceSecs < payload.nbf
  ) {
    throw new Error(`JWT not valid before ${payload.nbf} (now=${now})`);
  }
  if (issuer !== undefined && payload.iss !== issuer) {
    throw new Error(`JWT iss mismatch: expected ${issuer}, got ${payload.iss}`);
  }
  if (subject !== undefined && payload.sub !== subject) {
    throw new Error(`JWT sub mismatch: expected ${subject}, got ${payload.sub}`);
  }
  if (audience !== undefined) {
    const aud = payload.aud;
    const ok = Array.isArray(aud) ? aud.includes(audience) : aud === audience;
    if (!ok) {
      throw new Error(
        `JWT aud mismatch: expected ${audience}, got ${JSON.stringify(aud)}`,
      );
    }
  }

  return { header, payload };
}

function escapeXml(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

export const FT_SAML_IDP_KEY = Object.freeze({
  certificatePem:
    "-----BEGIN CERTIFICATE-----\n" +
    "MIIC7DCCAdSgAwIBAgIUfDa5q3S9r5s07hVYBpr8p2YNV6AwDQYJKoZIhvcNAQEL\n" +
    "BQAwFjEUMBIGA1UEAwwLZnQtc2FtbC1pZHAwHhcNMjYxMjI2MTMzNjMyWhcNMzYx\n" +
    "MjIzMTMzNjMyWjAWMRQwEgYDVQQDDAtmdC1zYW1sLWlkcDCCASIwDQYJKoZIhvcN\n" +
    "AQEBBQADggEPADCCAQoCggEBALzA1meENws/HUH4DLiEBK8z3VD7ZrmIYYo6aDBW\n" +
    "xE/LvZQ1LAi00B7Cco1u3LBYcCiKQDRxqut/aP4C+VeS4C5yb5zHKtgYgTJzCRLl\n" +
    "Q9i8ma1u/KySzYxseYR4EDlhbylAtATUGoMXubzi5lgsSe5qLfMyIR4/EGemTYbM\n" +
    "rSxgr3axJqt1CdEuQYpexb7B6SdZ/JmjIxQmRu2tQLHMI9R/thjB8PMgWnPw24Gg\n" +
    "YDW2TgHkUKda8jhJihnN9HSPxzq8CB4xISqKWIxF5fDsY0+16mUzgxf8nv7nlNty\n" +
    "iwYAqm20HrbfigaTkqDC6O9oX2Z16e80KcGpNPV1Y+oss3UCAwEAAaMyMDAwHQYD\n" +
    "VR0OBBYEFNlONVLEODfSt9dZK28B8Han6iqUMA8GA1UdEwEB/wQFMAMBAf8wDQYJ\n" +
    "KoZIhvcNAQELBQADggEBAJ967dBNo5rXxtbA4sE25VrrxuzqXT/5yUJOcqoNKKIT\n" +
    "fMVmDG9l3spHNBFD56Kv4gRSSZ8iXVtuveUGD7rjeQUjibpFozDMbJvw6QMIQKi/\n" +
    "H5lwP5VZ6BUHcGhA8d5LP79vGNz2JpKHIo+TBrRCzdIa8o+Hlt/eoAE3F0CKHL+O\n" +
    "GkoQe8rW105X35WXjRDS+pfIp5dZRwW/6RDC6wBO6XF20v3g7mtadAgs5/ETjlqG\n" +
    "nlw1g/UJCZqnw0lBfL0SQgSqVPNx5gLPwjjDo0ce+m66j1D7aPJrJyhLlA16pCrd\n" +
    "b2Lrz4GevxqhdnfkYRvkc+azPvvUY7pyAaUEP3hN6jM=\n" +
    "-----END CERTIFICATE-----\n",
  privateKeyPem:
    "-----BEGIN PRIVATE KEY-----\n" +
    "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC8wNZnhDcLPx1B\n" +
    "+Ay4hASvM91Q+2a5iGGKOmgwVsRPy72UNSwItNAewnKNbtywWHAoikA0carrf2j+\n" +
    "AvlXkuAucm+cxyrYGIEycwkS5UPYvJmtbvysks2MbHmEeBA5YW8pQLQE1BqDF7m8\n" +
    "4uZYLEnuai3zMiEePxBnpk2GzK0sYK92sSardQnRLkGKXsW+weknWfyZoyMUJkbt\n" +
    "rUCxzCPUf7YYwfDzIFpz8NuBoGA1tk4B5FCnWvI4SYoZzfR0j8c6vAgeMSEqiliM\n" +
    "ReXw7GNPteplM4MX/J7+55TbcosGAKpttB6234oGk5KgwujvaF9mdenvNCnBqTT1\n" +
    "dWPqLLN1AgMBAAECggEAOp5kt5c/BPYf3vnq8W7GiabAx8Kbn2j0adpDuydnJiTv\n" +
    "BlURDM8ihzr6GmRgkz+T7XMqB195plNWRvSjfQf3KVWOxhCwhJXvobxKCB09WdUQ\n" +
    "oOUEAZBB16dkgbhLyZYx0Izwm0NHzIiUvU12HdH7T9iX1pwt3tfU/2uNThzIdywx\n" +
    "tAXsP54EHpKGlHSNdLsjqLLwexA4w9R4GeRtVocGsgcIorDNVbkT0oB87FL3gq0b\n" +
    "2yeaNcbDbR7vl/ErJAJckZntm4s7es476sJwsZW6flDSI3ZW76IfeFWqz2OO8GR+\n" +
    "1BAFEyqS1w7TZuNRvodVBfVieracxHf+PNiMjh1szQKBgQD+WhFV0MUJs6d137Xe\n" +
    "g/98tAAcq5rlbg7LvCipLvhW40zut5e9NoIxrUwnnvCkpUTzDOMkGFBNaA1YGXPx\n" +
    "gc2Nch5L/X4TeLzcW4F/297sgduCWmEzsVea8f9fBvXnJ4zcfbK0Gp39uj2mARMp\n" +
    "jHlAX831rVujPM20yIYuM8ECRwKBgQC9+fORvl8AX0BE0XLbUIl9nyCnt/z/jPID\n" +
    "IcN908zHe49LU4Mg01DfiiBwjs4fieT6Z69ctxPi1kSdFFQWE8HNqeT5WftNHMHK\n" +
    "g4ailQQOBCk25X8geQhrHxFmwfrhoKa0b1WjEhdWEQWiFxST1K0Kwlo3cpjTDhlW\n" +
    "e0Kid1eeYwKBgATW8+N9IHKpz3Lnuc8tFcxqpGHnRgA9ktx/jQqDEUid9JXKOoHo\n" +
    "KpwFXyCV3qBTYLd7NEs4hzah1zco7NLYlG+vjzIE9cQrFPTgbNtg9KHtap7VV2oj\n" +
    "YrZZCnHlcQJf90cuwRq6Mu1kAM5K0PGGcbwu1n1pOggmHQfmlN8GLxL7AoGBALPf\n" +
    "ygMg4QqVJWEDf2CwbL4IwP6Mcnv0k+DrQxIMTEREdXS46dtWuaguPHDWhcvO4INH\n" +
    "UP7USXvprKWd7c/JfSKhzi9aR1rH86Uvy3Z86Y3r2qojua6hapsim3NUD5s6ZR1K\n" +
    "nSb9piLTkyXZ/J3MLNuXEZyWYKTVIKCFrJ3vqYJJAoGBAMP82CnJ/vNXKpNAv99a\n" +
    "OmxGC+auKPi/bYzcMk/Oz/GXm/0jtcBR9+lqp0VyN97q+q/yqH+BvHjA4pPLPPCN\n" +
    "KhKvEwj6hehFM6EdpTLwA7wNUWZzak/x1GsNKA0Ki1b/ieDlOTfueWV1wqPx5jmi\n" +
    "hrPRtT5tHPWIr3/RE8Bw+lY1\n" +
    "-----END PRIVATE KEY-----\n",
});

function buildSamlSignatureXml(assertionId, digestBase64) {
  const signedInfo =
    `<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">` +
    `<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:CanonicalizationMethod>` +
    `<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"></ds:SignatureMethod>` +
    `<ds:Reference URI="#${escapeXml(assertionId)}">` +
    `<ds:Transforms>` +
    `<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"></ds:Transform>` +
    `<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:Transform>` +
    `</ds:Transforms>` +
    `<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></ds:DigestMethod>` +
    `<ds:DigestValue>${digestBase64}</ds:DigestValue>` +
    `</ds:Reference>` +
    `</ds:SignedInfo>`;
  const sigBase64 = crypto
    .sign("sha256", Buffer.from(signedInfo, "utf8"), FT_SAML_IDP_KEY.privateKeyPem)
    .toString("base64");
  const certBody = FT_SAML_IDP_KEY.certificatePem
    .replace(/-----BEGIN CERTIFICATE-----|-----END CERTIFICATE-----|\s+/g, "");
  return (
    `<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">` +
    signedInfo.replace(` xmlns:ds="http://www.w3.org/2000/09/xmldsig#"`, "") +
    `<ds:SignatureValue>${sigBase64}</ds:SignatureValue>` +
    `<ds:KeyInfo><ds:X509Data><ds:X509Certificate>${certBody}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>` +
    `</ds:Signature>`
  );
}

export function buildSamlAssertionXml({
  nameId,
  issuer = "http://127.0.0.1:18082/saml/metadata",
  audience = "http://localhost:8080/t/ft-primary",
  recipient = "http://localhost:8080/t/ft-primary/federation/saml/ft-upstream-saml/acs",
  ttlSecs = 300,
  notOnOrAfter,
  sessionIndex = `_sess_${crypto.randomUUID()}`,
  attributes = {},
} = {}) {
  if (!nameId) {
    throw new Error("buildSamlAssertionXml requires nameId");
  }
  const now = new Date();
  const issueInstant = now.toISOString();
  const expInstant =
    notOnOrAfter || new Date(now.getTime() + ttlSecs * 1000).toISOString();
  const assertionId = `_assert_${crypto.randomUUID().replace(/-/g, "")}`;

  const attrXml = Object.entries(attributes)
    .filter(([, v]) => v !== undefined && v !== null)
    .map(
      ([k, v]) =>
        `<saml:Attribute Name="${escapeXml(k)}"><saml:AttributeValue>${escapeXml(v)}</saml:AttributeValue></saml:Attribute>`,
    )
    .join("");

  const attrStatement = attrXml
    ? `<saml:AttributeStatement>${attrXml}</saml:AttributeStatement>`
    : "";

  // Canonical attribute order (ID, IssueInstant, Version) so the string matches Exc-C14N byte-for-byte.
  const openTag = `<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="${assertionId}" IssueInstant="${issueInstant}" Version="2.0">`;
  const issuerXml = `<saml:Issuer>${escapeXml(issuer)}</saml:Issuer>`;
  const bodyXml =
    `<saml:Subject>` +
    `<saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">${escapeXml(nameId)}</saml:NameID>` +
    `<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">` +
    `<saml:SubjectConfirmationData NotOnOrAfter="${escapeXml(expInstant)}" Recipient="${escapeXml(recipient)}"></saml:SubjectConfirmationData>` +
    `</saml:SubjectConfirmation>` +
    `</saml:Subject>` +
    `<saml:Conditions NotBefore="${issueInstant}" NotOnOrAfter="${escapeXml(expInstant)}">` +
    `<saml:AudienceRestriction><saml:Audience>${escapeXml(audience)}</saml:Audience></saml:AudienceRestriction>` +
    `</saml:Conditions>` +
    `<saml:AuthnStatement AuthnInstant="${issueInstant}" SessionIndex="${escapeXml(sessionIndex)}">` +
    `<saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext>` +
    `</saml:AuthnStatement>` +
    attrStatement;
  const closeTag = `</saml:Assertion>`;

  const unsignedCanonical = openTag + issuerXml + bodyXml + closeTag;
  const digestBase64 = crypto
    .createHash("sha256")
    .update(unsignedCanonical, "utf8")
    .digest("base64");
  const sigXml = buildSamlSignatureXml(assertionId, digestBase64);

  return openTag + issuerXml + sigXml + bodyXml + closeTag;
}

export function buildSamlResponseXml({
  assertionXml,
  destination,
  inResponseTo,
  issuer = "http://127.0.0.1:18082/saml/metadata",
}) {
  const id = `_resp_${crypto.randomUUID().replace(/-/g, "")}`;
  const issueInstant = new Date().toISOString();
  const inRespAttr = inResponseTo
    ? ` InResponseTo="${escapeXml(inResponseTo)}"`
    : "";
  const destAttr = destination ? ` Destination="${escapeXml(destination)}"` : "";
  return (
    `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="${id}" Version="2.0" IssueInstant="${issueInstant}"${destAttr}${inRespAttr}>` +
    `<saml:Issuer>${escapeXml(issuer)}</saml:Issuer>` +
    `<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success" /></samlp:Status>` +
    assertionXml +
    `</samlp:Response>`
  );
}

export function encodeSamlAssertionBase64Url(xml) {
  return base64UrlEncode(Buffer.from(xml, "utf8"));
}
