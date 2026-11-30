"""Reads the challengePassword from a PKCS#10 CSR (DER) without caring which ASN.1 string type the
client used. macOS does not encode it the way Python's x509 library expects, so we walk the DER ourselves."""

CHALLENGE_OID = bytes.fromhex("2a864886f70d010907")      # 1.2.840.113549.1.9.7


class CSRError(ValueError):
    pass


def _tlv(buf, pos):
    """Returns (tag, value_start, value_end) of the DER element at pos."""
    if pos + 2 > len(buf):
        raise CSRError("truncated")
    tag, length = buf[pos], buf[pos + 1]
    pos += 2
    if length & 0x80:
        n = length & 0x7F
        if n == 0 or n > 4 or pos + n > len(buf):
            raise CSRError("bad length")
        length = int.from_bytes(buf[pos:pos + n], "big")
        pos += n
    if pos + length > len(buf):
        raise CSRError("truncated")
    return tag, pos, pos + length


def _children(buf, start, end):
    pos = start
    while pos < end:
        tag, vs, ve = _tlv(buf, pos)
        yield tag, vs, ve
        pos = ve


def challenge_password(der):
    return challenge_info(der)[0]


def challenge_info(der):
    """(challenge, asn1_tag) - the tag is only used for log messages."""
    if len(der) > 64 * 1024:
        raise CSRError("too large")
    tag, s, e = _tlv(der, 0)                                  # CertificationRequest SEQUENCE
    if tag != 0x30:
        raise CSRError("not a CSR")
    tag, s, e = next(_children(der, s, e))                    # CertificationRequestInfo SEQUENCE
    if tag != 0x30:
        raise CSRError("not a CSR")
    for tag, vs, ve in _children(der, s, e):
        if tag != 0xA0:                                       # [0] attributes
            continue
        for atag, as_, ae in _children(der, vs, ve):          # Attribute SEQUENCE
            parts = list(_children(der, as_, ae))
            if atag != 0x30 or len(parts) != 2:
                continue
            (otag, os_, oe), (stag, ss, se) = parts
            if otag != 0x06 or der[os_:oe] != CHALLENGE_OID or stag != 0x31:
                continue
            for vtag, vvs, vve in _children(der, ss, se):     # first value, any string type
                raw = der[vvs:vve]
                if vtag == 0x1E:                              # BMPString (UTF-16BE)
                    return raw.decode("utf-16-be"), vtag
                return raw.decode("utf-8"), vtag
    raise CSRError("no challengePassword in CSR")
