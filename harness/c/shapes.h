/*
 * Packets made for a unit, part of harness/c/generate.c (included there once, after its draws). Mutating the packets of
 * upstream's tests goes where those packets already go; a shape builds a packet of the unit's protocol from nothing,
 * its types drawn and its lengths agreeing with them, so that the draws go into the printer's other branches too. Every
 * choice comes from the judgement's seed. A shape writes a whole link-layer packet and says where the unit's bytes
 * start; the case it goes into is one the reference is asked about like any drawn case.
 */

struct made_packet {
    uint8_t b[4096];
    uint32_t n;
    uint32_t from;              /* where the unit's bytes start */
    uint32_t linktype;          /* a DLT_ value */
};

static void m8(struct made_packet *m, uint32_t v)
{
    if (m->n < sizeof m->b)
        m->b[m->n++] = (uint8_t)v;
}

static void m16(struct made_packet *m, uint32_t v) { m8(m, v >> 8); m8(m, v); }
static void m24(struct made_packet *m, uint32_t v) { m8(m, v >> 16); m16(m, v); }
static void m32(struct made_packet *m, uint32_t v) { m16(m, v >> 16); m16(m, v); }

static void m_random(struct made_packet *m, uint32_t n)
{
    while (n--)
        m8(m, (uint32_t)next64());
}

/* n bytes of text, mostly printable, now and then a NUL, a control character or a byte above 127. */
static void m_text(struct made_packet *m, uint32_t n)
{
    while (n--)
        m8(m, chance(92) ? 32 + below(95) : chance(30) ? 0 : (uint32_t)next64());
}

/* A value of a list, or now and then any value below `limit`. */
static uint32_t pick(const uint16_t *list, size_t count, uint32_t limit)
{
    return chance(90) ? list[below((uint32_t)count)] : below(limit);
}
#define PICK(list, limit) pick(list, sizeof list / sizeof list[0], limit)

/* A 16-bit length or type written after the fact. */
static void m_set16(struct made_packet *m, uint32_t at, uint32_t v)
{
    if (at + 1 < sizeof m->b) {
        m->b[at] = (uint8_t)(v >> 8);
        m->b[at + 1] = (uint8_t)v;
    }
}

static void m_ethernet(struct made_packet *m, uint32_t ethertype)
{
    m->n = 0;
    m->linktype = 1;            /* DLT_EN10MB */
    m_random(m, 12);
    m16(m, ethertype);
    m->from = m->n;
}

/* Ethernet, IPv4 and UDP around what follows; m_udp_end() sets the two lengths and the IPv4 checksum. */
static void m_udp(struct made_packet *m, uint32_t sport, uint32_t dport)
{
    m_ethernet(m, 0x0800);
    m8(m, 0x45); m8(m, 0); m16(m, 0); m32(m, (uint32_t)next64() & 0xffff0000u);
    m8(m, 1 + below(255)); m8(m, 17); m16(m, 0);
    m_random(m, 8);
    m16(m, sport); m16(m, dport); m16(m, 0); m16(m, 0);
    m->from = m->n;
}

static void m_udp_end(struct made_packet *m)
{
    uint32_t sum = 0;
    m_set16(m, 16, m->n - 14);
    m_set16(m, 38, m->n - 34);
    for (uint32_t i = 14; i < 34; i += 2)
        sum += (uint32_t)m->b[i] << 8 | m->b[i + 1];
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    m_set16(m, 24, chance(95) ? ~sum & 0xffff : sum);
}

/* ------------------------------------------------------------------ ARP: Ethernet's and its kin, Frame Relay, ATM */

/* n bytes of a Q.922 address: the last byte, and it alone, with its low bit set; now and then not. */
static void m_q922(struct made_packet *m, uint32_t n)
{
    for (uint32_t i = 0; i < n; i++) {
        uint32_t v = (uint32_t)next64() & 0xfe;
        if (i + 1 == n)
            v |= 1;
        m8(m, chance(8) ? (uint32_t)next64() : v);
    }
}

static void make_arp(struct made_packet *m)
{
    static const uint16_t hrds[] = {1, 6, 7, 23, 24, 32}, ops[] = {1, 2, 3, 4, 8, 9, 10};
    static const uint16_t pros[] = {0x0800, 0x0800, 0x0800, 0x0800, 0x1000, 0x86dd, 0x0806, 0x8035};
    uint32_t kind = below(100), pro = PICK(pros, 65536), op = PICK(ops, 65536);
    m_ethernet(m, 0x0806);
    if (kind < 35) {                                        /* ATM (RFC 2225): types and lengths of six fields */
        uint32_t len[6], at;
        for (int i = 0; i < 6; i++)
            len[i] = i == 2 || i == 5 ? (chance(75) ? 4 : below(3) ? below(20) : 0) : (chance(30) ? 0 : 1 + below(20));
        m16(m, 19); m16(m, pro);
        m8(m, len[0] | (chance(30) ? 0x40 : 0)); m8(m, len[1] | (chance(10) ? 0x40 : 0));
        m16(m, op);
        m8(m, len[2]); m8(m, len[3] | (chance(30) ? 0x40 : 0)); m8(m, len[4] | (chance(10) ? 0x40 : 0)); m8(m, len[5]);
        at = 0;
        for (int i = 0; i < 6; i++)
            at += len[i];
        m_random(m, at);
    } else {
        int relay = kind < 60;
        uint32_t hln = relay ? (chance(85) ? 2 + below(3) : below(8)) : (chance(70) ? 6 : chance(20) ? 0 : 1 + below(20));
        uint32_t pln = chance(80) ? 4 : chance(20) ? 0 : 1 + below(18);
        m16(m, relay ? 15 : PICK(hrds, 65536)); m16(m, pro);
        m8(m, hln); m8(m, pln); m16(m, op);
        for (int side = 0; side < 2; side++) {
            if (side == 1 && chance(30))
                for (uint32_t i = 0; i < hln; i++)          /* an unknown target: zeros */
                    m8(m, 0);
            else if (relay)
                m_q922(m, hln);
            else
                m_random(m, hln);
            m_random(m, pln);
        }
    }
    if (chance(20))
        m_random(m, below(24));                             /* the frame's padding */
}

/* ------------------------------------------------------------------ BOOTP and DHCP */

static void m_dhcp_option(struct made_packet *m)
{
    static const uint16_t tags[] = {
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29,
        30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 46, 47, 48, 49, 50, 51, 52, 52, 53, 53,
        54, 55, 55, 56, 57, 58, 59, 60, 61, 61, 61, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 77, 78, 79,
        81, 81, 81, 82, 82, 82, 83, 88, 89, 90, 91, 92, 93, 94, 95, 97, 100, 101, 112, 113, 114, 116, 117, 118, 119,
        121, 121, 138, 143, 143, 145, 146, 150, 161, 249, 249, 252, 255};
    static const uint16_t sizes[] = {0, 1, 1, 2, 3, 4, 4, 5, 6, 7, 8, 8, 12, 16};
    uint32_t tag = PICK(tags, 256), len_at, start;
    m8(m, tag);
    if (tag == 0 || tag == 255)
        return;
    len_at = m->n;
    m8(m, 0);
    start = m->n;
    switch (tag) {
    case 81:                                                /* FQDN: flags, two result codes, a name */
        if (chance(90)) {
            m8(m, chance(75) ? below(16) : (uint32_t)next64());
            m8(m, chance(60) ? 0 : (uint32_t)next64());
            m8(m, chance(60) ? 0 : (uint32_t)next64());
            m_text(m, below(14));
        } else
            m_random(m, below(3));
        break;
    case 61:                                                /* a client identifier: a type and its bytes */
        if (chance(90)) {
            static const uint16_t types[] = {0, 1, 6, 7, 15, 23, 24};
            uint32_t type = PICK(types, 256);
            m8(m, type);
            if (type == 0)
                m_text(m, below(14));
            else
                m_random(m, below(10));
        }
        break;
    case 82:                                                /* the relay agent's sub-options */
        for (uint32_t i = below(4); i > 0; i--) {
            static const uint16_t subs[] = {1, 2, 6, 5, 9};
            uint32_t n = below(10);
            m8(m, PICK(subs, 256));
            m8(m, chance(93) ? n : n + 1 + below(40));
            if (chance(70))
                m_text(m, n);
            else
                m_random(m, n);
        }
        if (chance(10))
            m_random(m, 1);
        break;
    case 121: case 249:                                     /* classless routes: a width, its octets, a router */
        for (uint32_t i = 1 + below(3); i > 0; i--) {
            uint32_t width = chance(92) ? below(33) : below(256);
            m8(m, width);
            m_random(m, (width <= 32 ? (width + 7) / 8 : 0) + (chance(92) ? 4 : below(4)));
        }
        break;
    case 77:                                                /* user classes: each a length and its text */
        for (uint32_t i = below(4); i > 0; i--) {
            uint32_t n = chance(92) ? 1 + below(8) : 0;
            m8(m, chance(93) ? n : n + 1 + below(40));
            m_text(m, n);
        }
        if (chance(10))
            m_random(m, 1);
        break;
    case 143:                                               /* SZTP: addresses, each a 16-bit length and its text */
        for (uint32_t i = below(3); i > 0; i--) {
            uint32_t n = below(12);
            m16(m, chance(92) ? n : n + 1 + below(300));
            m_text(m, n);
        }
        if (chance(15))
            m_random(m, 1);
        break;
    case 53:
        if (chance(90))
            m8(m, chance(90) ? 1 + below(13) : (uint32_t)next64());
        else
            m_random(m, PICK(sizes, 24));
        break;
    case 55:
        for (uint32_t i = below(12); i > 0; i--)
            m8(m, PICK(tags, 256));
        break;
    case 46: case 52: case 19: case 20: case 27: case 29: case 30: case 31: case 34: case 36: case 39: case 116:
        if (chance(85))
            m8(m, chance(80) ? below(10) : (uint32_t)next64());
        else
            m_random(m, PICK(sizes, 24));
        break;
    default:
        if (chance(50))
            m_text(m, PICK(sizes, 32));
        else
            m_random(m, PICK(sizes, 32));
        break;
    }
    if (m->n - start > 255)
        m->n = start + 255;
    m->b[len_at] = (uint8_t)(chance(96) ? m->n - start : below(64));
}

/* A field of n bytes that holds a text: empty, ended by a NUL, or filling the field. */
static void m_field(struct made_packet *m, uint32_t n)
{
    uint32_t used = chance(50) ? 0 : chance(10) ? n : 1 + below(16);
    m_text(m, used);
    for (uint32_t i = used; i < n; i++)
        m8(m, 0);
}

static void make_bootp(struct made_packet *m)
{
    int reply = chance(50);
    uint32_t vendor = below(100);
    m_udp(m, reply ? 67 : 68, reply ? 68 : 67);
    m8(m, chance(92) ? 1 + (uint32_t)reply : below(256));
    m8(m, chance(85) ? 1 : below(256));
    m8(m, chance(85) ? 6 : below(20));
    m8(m, chance(60) ? 0 : below(256));
    m32(m, chance(20) ? 0 : (uint32_t)next64());
    m16(m, chance(50) ? 0 : (uint32_t)next64());
    m16(m, chance(40) ? 0 : chance(60) ? 0x8000 : (uint32_t)next64());
    for (int i = 0; i < 4; i++)                             /* the client's, your, the server's, the gateway's */
        m32(m, chance(50) ? 0 : (uint32_t)next64());
    m_random(m, 16);
    m_field(m, 64);
    m_field(m, 128);
    if (vendor < 70) {                                      /* RFC 1048 options */
        m32(m, 0x63825363u);
        for (uint32_t i = below(9); i > 0; i--)
            m_dhcp_option(m);
        if (chance(70))
            m8(m, 255);
        if (chance(20))
            for (uint32_t i = below(12); i > 0; i--)
                m8(m, 0);
    } else if (vendor < 90) {                               /* CMU: a magic, flags, eight addresses */
        m8(m, 'C'); m8(m, 'M'); m8(m, 'U'); m8(m, 0);
        m32(m, chance(50) ? (uint32_t)below(2) << 24 : (uint32_t)next64());
        for (int i = 0; i < 8; i++)
            m32(m, chance(40) ? 0 : (uint32_t)next64());
        for (int i = 0; i < 24; i++)
            m8(m, 0);
    } else {                                                /* another vendor's, or none */
        m32(m, chance(50) ? 0 : (uint32_t)next64());
        m_random(m, below(60));
    }
    m_udp_end(m);
}

/* ------------------------------------------------------------------ LLDP */

static uint32_t tlv_open(struct made_packet *m)
{
    uint32_t at = m->n;
    m16(m, 0);
    return at;
}

/* The 7 bits of the type and the 9 of the length, the length mostly that of what was written. */
static void tlv_close(struct made_packet *m, uint32_t at, uint32_t type)
{
    uint32_t n = m->n - at - 2;
    if (n > 511) {
        m->n = at + 2 + 511;
        n = 511;
    }
    m_set16(m, at, type << 9 | (chance(97) ? n : below(64)));
}

/* A network address: its family (IPv4, IPv6, 802, another) and, mostly, as many bytes as the family takes. */
static void m_network_address(struct made_packet *m)
{
    static const uint16_t families[] = {1, 2, 6, 7, 3}, sizes[] = {4, 16, 6, 8, 2};
    uint32_t i = below(5);
    m8(m, chance(93) ? families[i] : below(256));
    m_random(m, chance(88) ? sizes[i] : below(18));
}

/* A chassis or port identifier: a subtype, then what it calls for. */
static void m_identifier(struct made_packet *m, int port)
{
    uint32_t subtype = chance(93) ? 1 + below(7) : below(256);
    m8(m, subtype);
    if (subtype == (port ? 3u : 4u))
        m_random(m, chance(90) ? 6 : below(8));
    else if (subtype == (port ? 4u : 5u))
        m_network_address(m);
    else
        m_text(m, below(20));
}

/* The bytes after an organisation's subtype: mostly the size the subtype calls for, else near it or any. */
static void m_sized(struct made_packet *m, uint32_t usual)
{
    m_random(m, chance(75) ? usual : chance(50) ? below(usual + 1) : usual + below(12));
}

static void m_dcbx(struct made_packet *m)
{
    static const uint16_t usual[] = {0, 10, 17, 6, 4};
    for (uint32_t i = below(5); i > 0; i--) {
        uint32_t type = chance(90) ? 1 + below(4) : 1 + below(127), at = tlv_open(m);
        uint32_t n = type < 5 ? usual[type] : below(20);
        if (type == 4)
            n += 6 * below(3);
        m_sized(m, n);
        tlv_close(m, at, type);
    }
    if (chance(20))
        m16(m, chance(50) ? 0 : (uint32_t)next64());
}

static void m_tia(struct made_packet *m)
{
    uint32_t subtype = chance(93) ? 1 + below(11) : below(256);
    m8(m, subtype);
    switch (subtype) {
    case 1: m_sized(m, 3); break;
    case 2: m_sized(m, 4); break;
    case 3: {                                               /* a location: its format, then its data */
        uint32_t format = chance(92) ? 1 + below(3) : below(256);
        m8(m, format);
        if (format == 1)
            m_sized(m, 16);
        else if (format == 2) {                             /* civic: a length, what, a country, the elements */
            uint32_t at = m->n;
            m8(m, 0);
            m8(m, chance(90) ? below(3) : below(256));
            m_text(m, 2);
            for (uint32_t i = below(5); i > 0; i--) {
                uint32_t n = chance(92) ? 1 + below(10) : 0;
                m8(m, chance(90) ? 1 + below(32) : below(256));
                m8(m, chance(93) ? n : n + 1 + below(30));
                m_text(m, n);
            }
            if (at < sizeof m->b)
                m->b[at] = (uint8_t)(chance(92) ? m->n - at - 1 : below(40));
        } else if (format == 3)
            m_text(m, below(26));
        else
            m_random(m, below(20));
        break;
    }
    case 4:
        m8(m, (uint32_t)next64());
        m16(m, chance(80) ? below(1100) : (uint32_t)next64());
        break;
    default:
        m_text(m, below(20));
        break;
    }
}

static void m_8021(struct made_packet *m)
{
    static const uint16_t usual[] = {0, 2, 3, 6, 5, 0, 0, 5, 2, 21, 21, 2, 7, 5, 4};
    uint32_t subtype = chance(93) ? 1 + below(14) : below(256);
    m8(m, subtype);
    if (subtype == 3 || subtype == 4) {                     /* a VLAN's name, a protocol's identity */
        uint32_t n = below(12);
        if (subtype == 3)
            m16(m, (uint32_t)next64());
        m8(m, chance(90) ? n : n + 1 + below(20));
        m_text(m, n);
    } else if (subtype == 12)
        m_sized(m, 1 + 3 * below(4));
    else if (subtype == 14)
        m_sized(m, 4 + 3 * below(4));
    else
        m_sized(m, subtype < 15 ? usual[subtype] : below(20));
}

static void m_organisation(struct made_packet *m)
{
    uint32_t who = below(100);
    if (who < 25) {                                         /* IEEE 802.1 */
        m24(m, 0x0080c2);
        m_8021(m);
    } else if (who < 40) {                                  /* IEEE 802.3 */
        static const uint16_t usual[] = {0, 5, 3, 5, 2};
        uint32_t subtype = chance(92) ? 1 + below(4) : below(256);
        m24(m, 0x00120f);
        m8(m, subtype);
        m_sized(m, subtype < 5 ? usual[subtype] : below(12));
    } else if (who < 68) {                                  /* TIA, LLDP-MED */
        m24(m, 0x0012bb);
        m_tia(m);
    } else if (who < 86) {                                  /* DCBX */
        uint32_t subtype = chance(85) ? 2 : chance(60) ? 1 : below(256);
        m24(m, 0x001b21);
        m8(m, subtype);
        m_dcbx(m);
    } else if (who < 93) {                                  /* IANA */
        m24(m, 0x00005e);
        m8(m, chance(80) ? 1 : below(256));
        if (chance(90))
            m_text(m, 4 + below(30));
        else
            m_random(m, below(4));
    } else {
        m24(m, (uint32_t)next64());
        m_random(m, below(20));
    }
}

static void make_lldp(struct made_packet *m)
{
    uint32_t at;
    m_ethernet(m, 0x88cc);
    for (int port = 0; port < 2; port++) {
        at = tlv_open(m);
        m_identifier(m, port);
        tlv_close(m, at, 1 + (uint32_t)port);
    }
    at = tlv_open(m);
    m_random(m, chance(92) ? 2 : below(4));
    tlv_close(m, at, 3);
    for (uint32_t i = below(6); i > 0; i--) {
        uint32_t type = chance(60) ? 127 : chance(90) ? 4 + below(5) : below(128);
        at = tlv_open(m);
        switch (type) {
        case 4: case 5: case 6:
            m_text(m, below(40));
            break;
        case 7:
            m_random(m, chance(90) ? 4 : below(6));
            break;
        case 8: {                                           /* a management address, its interface, an OID */
            uint32_t where = m->n, oid;
            m8(m, 0);
            m_network_address(m);
            if (where < sizeof m->b)
                m->b[where] = (uint8_t)(chance(92) ? m->n - where - 1 : below(40));
            m8(m, chance(90) ? 1 + below(3) : below(256));
            m32(m, (uint32_t)next64());
            oid = chance(50) ? 0 : 1 + below(10);
            if (chance(80)) {
                m8(m, chance(92) ? oid : oid + 1 + below(20));
                m_text(m, oid);
            }
            break;
        }
        case 127:
            m_organisation(m);
            break;
        default:
            m_random(m, below(16));
            break;
        }
        if (type == 127 && chance(8))                       /* cut short, its length agreeing */
            m->n = at + 2 + below(m->n - at - 2 + 1);
        tlv_close(m, at, type);
    }
    if (chance(85))
        m16(m, 0);
}

/* ------------------------------------------------------------------ TIMED, RIPng, VQP, RPKI-RTR */

static void make_timed(struct made_packet *m)
{
    uint32_t type = chance(90) ? below(25) : below(256);
    m_udp(m, 525, 525);
    m8(m, type);
    m8(m, chance(90) ? 1 : below(256));
    m16(m, (uint32_t)next64());
    for (int i = 0; i < 2; i++)                             /* seconds and microseconds, of either sign, or small */
        m32(m, chance(30) ? 0 : chance(30) ? 0xffffffffu - below(3) : chance(50) ? below(1000000)
                                                                  : (uint32_t)next64());
    m_field(m, chance(70) ? below(24) : 256);
    m_udp_end(m);
}

static void make_ripng(struct made_packet *m)
{
    int whole = chance(20);                                 /* the request for the whole table: one entry, zeros, metric 16; or nearly */
    uint32_t cmd = whole ? 1 : chance(92) ? 1 + below(2) : below(256);
    m_udp(m, 521, 521);
    m8(m, cmd);
    m8(m, chance(92) ? 1 : below(256));
    m16(m, 0);
    for (uint32_t i = whole || chance(25) ? 1 : below(8); i > 0; i--) {   /* prefix, tag, length, metric */
        if (whole || chance(30)) {
            uint32_t other = chance(60) ? 16 : chance(50) ? 15 : below(16);   /* zeros: all of them, or but for one byte */
            for (uint32_t j = 0; j < 16; j++)
                m8(m, j == other ? 1 + below(255) : 0);
        } else
            m_random(m, 16);
        m16(m, chance(50) ? 0 : (uint32_t)next64());
        m8(m, chance(90) ? below(129) : below(256));
        m8(m, chance(whole ? 90 : 30) ? 16 : chance(20) ? 0 : below(256));
    }
    if (chance(15))
        m_random(m, 1 + below(19));
    m_udp_end(m);
}

static void make_vqp(struct made_packet *m)
{
    static const uint16_t errors[] = {0, 3, 4, 5};
    static const uint16_t objects[] = {0x0c01, 0x0c02, 0x0c03, 0x0c04, 0x0c05, 0x0c06, 0x0c08};
    static const uint16_t usual[] = {4, 8, 8, 8, 14, 6, 6};
    uint32_t items = below(6);
    m_udp(m, 1589, 1589);
    m8(m, chance(94) ? 1 : below(256));
    m8(m, chance(90) ? 1 + below(4) : below(256));
    m8(m, PICK(errors, 256));
    m8(m, chance(85) ? items : below(256));
    m32(m, (uint32_t)next64());
    for (uint32_t i = 0; i < items; i++) {                  /* an object: its type, its length, its value */
        uint32_t k = below(7), n = chance(80) ? usual[k] : below(20);
        m32(m, chance(90) ? objects[k] : chance(30) ? 0 : (uint32_t)next64());
        m16(m, chance(93) ? n : n + 1 + below(40));
        if (k >= 1 && k <= 4)
            m_text(m, n);
        else
            m_random(m, n);
    }
    m_udp_end(m);
}

/* One PDU. INNER: 1 for the one an error report is about, 2 for an error report that ends at an edge, 0 for any. */
static void m_rpki_pdu(struct made_packet *m, int inner)
{
    static const uint16_t types[] = {0, 1, 2, 3, 4, 6, 7, 8, 10, 10, 10};
    uint32_t type = inner == 2 ? 10 : PICK(types, 256), at = m->n, body, total, ends[4];
    m8(m, chance(94) ? 0 : 1 + below(3));
    m8(m, type);
    m16(m, chance(80) ? below(9) : (uint32_t)next64());
    m32(m, 0);
    body = type == 0 || type == 1 || type == 7 ? 4 : type == 4 ? 12 : type == 6 ? 24 : 0;
    if (type == 10) {                                       /* an error report: the PDU it is about, and a text */
        uint32_t where = m->n, length;
        m32(m, 0);
        ends[0] = m->n - at;
        if (inner != 1 && chance(75))
            m_rpki_pdu(m, 1);
        ends[1] = m->n - at;
        length = m->n - where - 4;
        m_set16(m, where + 2, chance(90) ? length : length + below(40));
        length = inner == 2 && chance(50) ? 0 : below(24);   /* (a text of none: the one that shows a report cut in its length) */
        m32(m, chance(90) ? length : length + 1 + below(40));
        ends[2] = m->n - at;
        m_text(m, length);
    } else
        m_random(m, chance(88) ? body : below(30));
    ends[3] = m->n - at;
    total = chance(92) ? ends[3] : below(64);
    if (type == 10 && (inner == 2 || chance(25))) {         /* a report that says it ends where one of its fields does, or a byte beside */
        total = ends[below(4)];
        total = total + below(3) - 1;
    }
    m_set16(m, at + 6, total);
}

static void make_rpki_rtr(struct made_packet *m)
{
    uint32_t sum = chance(50) ? 323 : 1024 + below(60000);
    m_ethernet(m, 0x0800);
    m8(m, 0x45); m8(m, 0); m16(m, 0); m32(m, (uint32_t)next64() & 0xffff0000u);
    m8(m, 1 + below(255)); m8(m, 6); m16(m, 0);
    m_random(m, 8);
    m16(m, sum); m16(m, sum == 323 ? 1024 + below(60000) : 323);
    m32(m, (uint32_t)next64()); m32(m, (uint32_t)next64());
    m16(m, 0x5018); m16(m, (uint32_t)next64()); m16(m, 0); m16(m, 0);
    m->from = m->n;
    if (chance(40))
        m_rpki_pdu(m, 2);
    for (uint32_t i = 1 + below(5); i > 0; i--)
        m_rpki_pdu(m, 0);
    if (chance(10))
        m_random(m, 1 + below(7));
    m_set16(m, 16, m->n - 14);
}

/* ------------------------------------------------------------------ LWRES, the slow protocols, EIGRP, LMP, WB, DVMRP */

/* Ethernet and IPv4 around what follows; m_ip_end() sets the length and the checksum. */
static void m_ip(struct made_packet *m, uint32_t protocol)
{
    m_ethernet(m, 0x0800);
    m8(m, 0x45); m8(m, 0); m16(m, 0); m32(m, (uint32_t)next64() & 0xffff0000u);
    m8(m, 1 + below(255)); m8(m, protocol); m16(m, 0);
    m_random(m, 8);
    m->from = m->n;
}

/* Now and then the unit's bytes end early, wherever that is. */
static void m_short(struct made_packet *m)
{
    if (chance(7))
        m->n = m->from + below(m->n - m->from + 1);
}

static void m_ip_end(struct made_packet *m)
{
    uint32_t sum = 0;
    m_set16(m, 16, m->n - 14);
    for (uint32_t i = 14; i < 34; i += 2)
        sum += (uint32_t)m->b[i] << 8 | m->b[i + 1];
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    m_set16(m, 24, chance(95) ? ~sum & 0xffff : sum);
}

/* A count of things that follow: mostly the number written. */
static uint32_t m_count(uint32_t n)
{
    return chance(92) ? n : n + 1 + below(5);
}

/* A name of a said length, mostly ended by a NUL. */
static void m_lwres_name(struct made_packet *m)
{
    uint32_t n = below(14);
    m16(m, chance(94) ? n : n + 1 + below(30));
    m_text(m, n);
    m8(m, chance(90) ? 0 : 1 + below(255));
}

/* A name without its length in front: its length was written earlier, at `at`. */
static void m_lwres_named(struct made_packet *m, uint32_t at)
{
    uint32_t n = below(14);
    m_set16(m, at, chance(94) ? n : n + 1 + below(30));
    m_text(m, n);
    m8(m, chance(90) ? 0 : 1 + below(255));
}

static void m_lwres_address(struct made_packet *m)
{
    uint32_t family = chance(45) ? 1 : chance(80) ? 2 : below(9);
    uint32_t n = chance(80) ? (family == 1 ? 4 : family == 2 ? 16 : below(8)) : below(20);
    m32(m, family);
    m16(m, n);
    m_random(m, n);
}

static void m_lwres_class_type(struct made_packet *m)
{
    m16(m, chance(70) ? 1 : chance(70) ? 1 + below(5) : (uint32_t)next64());
    m16(m, chance(80) ? 1 + below(52) : (uint32_t)next64());
}

static void make_lwres(struct made_packet *m)
{
    static const uint16_t ops[] = {0, 1, 2, 3};
    uint32_t op = PICK(ops, 16), at, a, b;
    int response = chance(55);
    uint32_t opcode = op == 0 ? 0 : 0x00010000u + op;
    m_udp(m, response ? 921 : 1024 + below(60000), response ? 1024 + below(60000) : 921);
    at = m->n;
    m32(m, 0);
    m16(m, chance(92) ? 0 : 1 + below(3));
    m16(m, (uint32_t)response | (chance(10) ? (uint32_t)next64() & 0xfffe : 0));
    m32(m, (uint32_t)next64()); m32(m, opcode); m32(m, chance(70) ? 0 : (uint32_t)next64());
    m32(m, below(65536)); m16(m, (uint32_t)next64()); m16(m, (uint32_t)next64());
    if (op == 0) {
        m16(m, below(20));
        m_random(m, below(8));
    } else if (!response) {
        m32(m, (uint32_t)next64() & (chance(70) ? 3 : 0xffffffffu));
        if (op == 1) {
            m32(m, chance(85) ? below(4) : (uint32_t)next64());
            m_lwres_name(m);
        } else if (op == 2)
            m_lwres_address(m);
        else {
            m_lwres_class_type(m);
            m_lwres_name(m);
        }
    } else if (op == 1) {
        uint32_t where;
        m32(m, (uint32_t)next64() & (chance(70) ? 3 : 0xffffffffu));
        a = below(4); b = below(4);
        m16(m, m_count(a)); m16(m, m_count(b));
        where = m->n; m16(m, 0);
        m_lwres_named(m, where);
        while (a--)
            m_lwres_name(m);
        while (b--)
            m_lwres_address(m);
    } else if (op == 2) {
        uint32_t where;
        m32(m, (uint32_t)next64() & (chance(70) ? 3 : 0xffffffffu));
        a = below(4);
        m16(m, m_count(a));
        where = m->n; m16(m, 0);
        m_lwres_named(m, where);
        while (a--)
            m_lwres_name(m);
    } else {
        m32(m, (uint32_t)next64() & (chance(70) ? 3 : 0xffffffffu));
        m_lwres_class_type(m);
        m32(m, chance(50) ? below(100000) : (uint32_t)next64());
        a = below(4); b = below(3);
        m16(m, m_count(a)); m16(m, m_count(b));
        m_lwres_name(m);
        for (uint32_t i = a + b; i > 0; i--) {
            uint32_t n = below(12);
            m16(m, chance(95) ? n : n + 1 + below(30));
            m_random(m, n);
        }
    }
    if (chance(8))
        m_random(m, 1 + below(8));                          /* bytes after the message */
    m_short(m);
    a = chance(90) ? m->n - at : below(200);
    m_set16(m, at, 0);
    m_set16(m, at + 2, a);
    m_udp_end(m);
}

/* A type and a length that counts them: mostly the length the type calls for, the bytes agreeing with it. */
static void m_slow_tlv(struct made_packet *m, uint32_t type, uint32_t usual)
{
    uint32_t n = chance(85) ? usual : chance(20) ? below(2) : 2 + below(usual + 6);
    m8(m, type);
    m8(m, chance(96) ? n : below(256));
    m_random(m, n > 2 ? n - 2 : 0);
}

static void make_slow(struct made_packet *m)
{
    uint32_t subtype = chance(92) ? 1 + below(3) : below(256);
    m_ethernet(m, 0x8809);
    m8(m, subtype);
    if (subtype == 1 || subtype == 2) {
        m8(m, chance(94) ? 1 : below(256));
        for (uint32_t i = 1 + below(4); i > 0; i--) {
            uint32_t type = chance(85) ? 1 + below(subtype == 1 ? 3 : 1) : below(8);
            m_slow_tlv(m, type, subtype == 2 ? 16 : type == 3 ? 16 : 20);
        }
        if (chance(70)) {
            m8(m, 0); m8(m, 0);
        }
    } else if (subtype == 3) {
        static const uint16_t codes[] = {0, 0, 0, 1, 1, 1, 2, 3, 4, 4, 0xfe};
        uint32_t code = PICK(codes, 256);
        m16(m, (uint32_t)next64() & (chance(80) ? 0x7f : 0xffff));
        m8(m, code);
        if (code == 0 || code == 1) {
            if (code == 1)
                m16(m, (uint32_t)next64());
            for (uint32_t i = 1 + below(3); i > 0; i--) {
                uint32_t type = chance(85) ? 1 + below(code == 0 ? 2 : 4) : chance(50) ? 0xfe : below(256);
                m_slow_tlv(m, type, code == 0 ? 16 : 40);
            }
            if (chance(60)) {
                m8(m, 0); m8(m, 0);
            }
        } else if (code == 4)
            m8(m, chance(85) ? below(4) : below(256));
        else
            m_random(m, below(24));
    } else
        m_random(m, below(40));
    m_short(m);
}

/* ------------------------------------------------------------------ CDP */

/* One address: IPv4 by its NLPID, IPv6 by its LLC and SNAP header, or of another protocol, its lengths drawn. The first
 * two are told by all their fields: now and then the type, the protocol or the address length is another one, and the
 * address is of no known kind. */
static void m_cdp_address(struct made_packet *m)
{
    static const uint8_t ipv6[] = {0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x86, 0xdd};
    uint32_t kind = below(100), odd = chance(25) ? 1 + below(4) : 0, al;
    if (kind < 40) {
        m8(m, odd == 1 ? below(4) : 1); m8(m, 1); m8(m, odd == 2 ? below(256) : 0xcc);
        al = odd == 3 ? below(20) : 4;
    } else if (kind < 80) {
        uint32_t at = odd == 2 ? below(8) : 8;
        m8(m, odd == 1 ? below(4) : 2); m8(m, 8);
        for (uint32_t i = 0; i < 8; i++)
            m8(m, i == at ? below(256) : ipv6[i]);
        al = odd == 3 ? below(20) : 16;
    } else {
        uint32_t pl = below(12);
        m8(m, chance(80) ? 1 + below(2) : below(256)); m8(m, pl); m_random(m, pl);
        al = below(20);
    }
    m16(m, al);
    m_random(m, odd == 4 ? below(al + 1) : al);              /* (now and then fewer bytes than it says) */
}

static void make_cdp(struct made_packet *m)
{
    m->n = 0;
    m->linktype = 1;            /* DLT_EN10MB, IEEE 802.3: a length, then LLC and SNAP */
    m8(m, 0x01); m8(m, 0x00); m8(m, 0x0c); m24(m, 0xcccccc);
    m_random(m, 6);
    m16(m, 0);
    m24(m, 0xaaaa03); m24(m, 0x00000c); m16(m, 0x2000);
    m->from = m->n;
    m8(m, 1 + below(2)); m8(m, (uint32_t)next64()); m16(m, (uint32_t)next64());
    for (uint32_t i = 1 + below(5); i > 0; i--) {
        uint32_t type = chance(45) ? (chance(50) ? 0x02 : 0x16) : chance(95) ? 1 + below(0x17) : below(65536), at = m->n;
        m16(m, type); m16(m, 0);
        if (type == 0x02 || type == 0x16) {
            uint32_t count = below(5);
            m32(m, chance(92) ? count : below(8));
            while (count--)
                m_cdp_address(m);
            if (chance(8))
                m_random(m, below(6));                      /* stray data */
        } else if (type == 0x07)
            m_random(m, chance(80) ? 5 * below(4) : below(16));
        else if (type == 0x04 || type == 0x11)
            m_random(m, chance(85) ? 4 : below(8));
        else if ((type >= 0x0a && type <= 0x13) || type == 0x17)
            m_random(m, 1 + below(4));
        else
            m_text(m, below(24));
        m_set16(m, at + 2, chance(95) ? m->n - at : below(m->n - at + 4));
    }
    m_short(m);
    m_set16(m, 12, m->n - 14);
}

static void make_eigrp(struct made_packet *m)
{
    static const uint16_t opcodes[] = {1, 3, 4, 5, 6, 7};
    static const uint16_t types[] = {1, 2, 3, 4, 5, 0x102, 0x102, 0x103, 0x103, 0x202, 0x202, 0x203, 0x203,
                                     0x204, 0x302, 0x303};
    m_ip(m, 88);
    m8(m, chance(95) ? 2 : below(256));
    m8(m, PICK(opcodes, 256));
    m16(m, (uint32_t)next64());
    m32(m, chance(60) ? below(16) : (uint32_t)next64());
    m32(m, (uint32_t)next64()); m32(m, chance(50) ? 0 : (uint32_t)next64());
    m16(m, chance(70) ? 0 : (uint32_t)next64()); m16(m, (uint32_t)next64());
    for (uint32_t i = below(5); i > 0; i--) {
        uint32_t type = PICK(types, 65536), at = m->n, n;
        m16(m, type); m16(m, 0);
        if (type == 0x102 || type == 0x103) {               /* a route: its metric, then a prefix and its width */
            uint32_t width = chance(90) ? below(33) : below(256);
            m32(m, chance(25) ? 0 : (uint32_t)next64());
            if (type == 0x103) {
                m_random(m, 12);
                m32(m, (uint32_t)next64()); m16(m, 0);
                m8(m, chance(80) ? below(13) : below(256));
                m8(m, (uint32_t)next64());
            }
            m_random(m, 14);
            m8(m, width);
            m_random(m, width <= 32 ? (width + 7) / 8 + !width : below(5));
        } else if (type == 0x202 || type == 0x203) {
            m32(m, chance(25) ? 0 : (uint32_t)next64());
            if (type == 0x203) {
                m_random(m, 8);
                m32(m, (uint32_t)next64());
                m8(m, chance(80) ? below(13) : below(256));
                m8(m, (uint32_t)next64()); m16(m, (uint32_t)next64());
            }
            m_random(m, 20);
        } else
            m_random(m, type == 1 ? 8 : type == 4 ? 4 : type == 0x204 ? 8 : below(20));
        if (chance(10))                                     /* cut short, its length agreeing */
            m->n = at + 4 + below(m->n - at - 4 + 1);
        n = m->n - at;
        m_set16(m, at + 2, chance(95) ? n : below(64));
    }
    m_short(m);
    m_ip_end(m);
}

/* An LMP object's bytes: the size its class and type call for, made of small values and addresses alike. */
static void m_lmp_words(struct made_packet *m, uint32_t n)
{
    for (uint32_t i = 0; i + 4 <= n; i += 4)
        m32(m, chance(40) ? below(16) : (uint32_t)next64());
}

static void m_lmp_object(struct made_packet *m)
{
    static const uint16_t classes[] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 11, 12, 12, 12, 13, 13, 14, 20, 20, 51,
                                       51, 51};
    uint32_t class = PICK(classes, 256), type, n = 4, at = m->n, subobjects = 0;
    switch (class) {
    case 3: case 4:
        type = 1 + below(6); n = type == 3 || type == 4 ? 16 : 4; break;
    case 1: case 2: case 5: type = 1 + below(2); break;
    case 7: type = 1; n = 8; break;
    case 8: type = 1; n = 20; break;
    case 11: type = 1 + below(3); n = type == 2 ? 36 : 12; break;
    case 12: type = 1 + below(3); n = type == 2 ? 36 : 12; subobjects = below(4); break;
    case 13: type = 1 + below(3); n = (type == 2 ? 20 : 8) * below(4); break;
    case 14: type = 1 + below(3); n = (type == 2 ? 16 : 4) * below(4); break;
    case 20: type = 1 + below(2); break;
    case 51: type = 1 + below(4); n = type == 2 ? 16 : type == 3 ? 8 : 4; break;
    default: type = 1; break;
    }
    if (chance(6))
        type = below(128);
    if (chance(10))
        n = 4 * below(12);
    m8(m, type | (chance(50) ? 0x80 : 0));
    m8(m, class);
    m16(m, 0);
    if (class == 51 && type == 2 && n >= 4) {               /* a signal: its link type says which names */
        m8(m, chance(85) ? 5 + below(2) : below(256));
        m8(m, below(16)); m8(m, (uint32_t)next64()); m8(m, (uint32_t)next64());
        m_lmp_words(m, n - 4);
    } else
        m_lmp_words(m, n);
    while (subobjects--) {
        uint32_t sub = chance(88) ? 1 + below(2) : below(256);
        uint32_t len = sub == 1 ? 12 : sub == 2 ? 8 : 4 * (1 + below(3));
        if (chance(10))
            len = below(20);
        m8(m, sub); m8(m, len);
        m8(m, below(160)); m8(m, below(16));
        if (len > 4)
            m_lmp_words(m, len - 4);
    }
    n = m->n - at;
    m_set16(m, at + 2, chance(96) ? n : below(48));
}

static void make_lmp(struct made_packet *m)
{
    uint32_t at, n;
    m_udp(m, 701, 701);
    at = m->n;
    m16(m, chance(95) ? 0x1000 : (uint32_t)next64());
    m8(m, chance(70) ? below(4) : below(256));
    m8(m, chance(92) ? 1 + below(20) : below(256));
    m16(m, 0); m16(m, 0);
    for (uint32_t i = below(6); i > 0; i--)
        m_lmp_object(m);
    m_short(m);
    n = m->n - at;
    m_set16(m, at + 4, chance(92) ? n : chance(50) ? below(8) : n + below(64));
    m_udp_end(m);
}

/* A sender's address and a number, as white board names a page. */
static void m_wb_page(struct made_packet *m)
{
    m32(m, (uint32_t)next64()); m32(m, below(100));
}

/* Sequence numbers, then the drawing operations they count: each a time stamp, a length, flags, a type. */
static void m_wb_operations(struct made_packet *m)
{
    uint32_t first = chance(85) ? below(100) : (uint32_t)next64() & 0x7fffffffu, count = below(6);
    m32(m, first);
    m32(m, chance(92) ? first + count - 1 : first + below(20));
    for (uint32_t i = 0; i < count; i++) {
        uint32_t type = chance(60) ? 1 + below(15) : chance(70) ? 14 + below(2) : below(256);
        uint32_t n = below(14);
        m32(m, type == 14 || type == 15 ? first + i + below(count - i + 2) - chance(5) : (uint32_t)next64());
        m16(m, chance(95) ? n : below(200));
        m8(m, (uint32_t)next64()); m8(m, type);
        m_random(m, (n + 3) & ~3u);
    }
}

static void make_wb(struct made_packet *m)
{
    static const uint16_t types[] = {0, 0, 0, 1, 1, 2, 3, 3, 3, 4, 5, 7, 7};
    uint32_t type = PICK(types, 256);
    m_udp(m, 4567, 4567);
    m32(m, (uint32_t)next64()); m32(m, (uint32_t)next64()); m16(m, (uint32_t)next64());
    m8(m, type);
    m8(m, chance(70) ? 0 : below(256));
    if (type == 0) {
        m_wb_page(m);
        m_wb_operations(m);
    } else if (type == 1) {
        uint32_t n = below(4);
        m32(m, below(100)); m_wb_page(m);
        m32(m, below(100)); m_wb_page(m);
        m16(m, m_count(n)); m16(m, 0);
        for (uint32_t i = 0; i < n; i++)
            m_wb_page(m);
        m_text(m, below(16));
    } else if (type == 2) {
        m32(m, (uint32_t)next64()); m_wb_page(m);
        m32(m, below(100)); m32(m, below(100));
    } else if (type == 3) {
        m32(m, (uint32_t)next64()); m_wb_page(m);
        m_wb_operations(m);
    } else if (type == 5) {
        m_wb_page(m);
        m32(m, below(100)); m32(m, below(100));
    } else if (type == 7) {
        uint32_t states = below(4);
        m32(m, m_count(states));
        while (states--) {
            uint32_t n = below(4);
            m32(m, below(100)); m_wb_page(m);
            m8(m, m_count(n)); m8(m, 0); m16(m, 0);
            while (n--)
                m_wb_page(m);
        }
    } else
        m_random(m, below(24));
    m_short(m);
    m_udp_end(m);
}

static void make_dvmrp(struct made_packet *m)
{
    uint32_t code = chance(94) ? 1 + below(9) : below(256), at, sum = 0;
    m_ip(m, 2);
    at = m->n;
    m8(m, 0x13); m8(m, code); m16(m, 0);
    m8(m, 0); m8(m, (uint32_t)next64()); m8(m, below(256)); m8(m, below(4));
    if (code == 1) {                                        /* a probe: a generation, then neighbours */
        m32(m, (uint32_t)next64());
        for (uint32_t i = below(5); i > 0; i--)
            m32(m, (uint32_t)next64());
    } else if (code == 2) {                                 /* routes: a mask, then origins as wide as it */
        for (uint32_t i = 1 + below(3); i > 0; i--) {
            uint32_t mask[3], width = 1;
            for (int j = 0; j < 3; j++) {
                mask[j] = chance(50) ? 0 : chance(70) ? 0xff : below(256);
                m8(m, mask[j]);
                if (mask[j])
                    width = (uint32_t)j + 2;
            }
            for (uint32_t k = 1 + below(4); k > 0; k--) {
                m_random(m, width);
                m8(m, below(33) | (k == 1 && chance(92) ? 0x80 : 0));
            }
        }
    } else if (code == 4 || code == 6) {                    /* neighbours: an interface, its numbers, its peers */
        for (uint32_t i = below(4); i > 0; i--) {
            uint32_t n = below(4);
            m32(m, (uint32_t)next64());
            m8(m, (uint32_t)next64()); m8(m, (uint32_t)next64());
            if (code == 6)
                m8(m, (uint32_t)next64());
            m8(m, m_count(n));
            while (n--)
                m32(m, (uint32_t)next64());
        }
    } else {                                                /* a source, a group, a time */
        m32(m, (uint32_t)next64()); m32(m, (uint32_t)next64());
        if (code == 7)
            m32(m, chance(50) ? below(1000000) : (uint32_t)next64());
    }
    m_short(m);
    for (uint32_t i = at; i < m->n; i += 2)
        sum += (uint32_t)m->b[i] << 8 | (i + 1 < m->n ? m->b[i + 1] : 0);
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    if (at + 4 <= m->n)
        m_set16(m, at + 2, chance(90) ? ~sum & 0xffff : sum);
    m_ip_end(m);
}

/* ------------------------------------------------------------------ IGRP: three counts, and the routes they count */

static void make_igrp(struct made_packet *m)
{
    uint32_t count[3], routes = 0;
    for (int i = 0; i < 3; i++) {
        count[i] = chance(90) ? below(4) : (uint32_t)next64() & 0xffff;
        routes += count[i] < 4 ? count[i] : 0;
    }
    if (chance(30))                                         /* more routes than counted, or fewer */
        routes = below(8);
    m_ip(m, 9);
    m8(m, chance(85) ? 0x10 | (1 + below(2)) : (uint32_t)next64());
    m8(m, (uint32_t)next64()); m16(m, (uint32_t)next64());
    for (int i = 0; i < 3; i++)
        m16(m, count[i]);
    m16(m, (uint32_t)next64());
    while (routes--) {
        m_random(m, 3);
        m24(m, chance(30) ? below(3) : (uint32_t)next64());  /* the delay, then the bandwidth: none, or small */
        m24(m, chance(30) ? below(3) : (uint32_t)next64());
        m_random(m, 5);
    }
    if (chance(20))
        m_random(m, below(14));                             /* a route cut short */
    m_ip_end(m);
}

/* ------------------------------------------------------------------ M3UA: SCTP's data, a message, its parameters */

static void make_m3ua(struct made_packet *m)
{
    static const uint16_t classes[] = {0, 1, 2, 3, 4, 9};
    static const uint16_t tags[] = {0x0006, 0x0006, 0x0006, 0x0013, 0x0013, 0x0200, 0x0200, 0x0004, 0x0007, 0x0009, 0x000b,
        0x000c, 0x000d, 0x0011, 0x0012, 0x0204, 0x0205, 0x0206, 0x0207, 0x0208, 0x0209, 0x020a, 0x020b, 0x020c, 0x020e,
        0x0210, 0x0212, 0x0213};
    uint32_t start, size, class = PICK(classes, 256), kind = chance(90) ? below(8) : below(256);
    m_ip(m, 132);
    m_random(m, 12);                                        /* SCTP's header: ports, tag, checksum */
    m8(m, 0); m8(m, chance(90) ? 3 : below(8)); m16(m, 0);  /* a data chunk: its length is written below */
    m_random(m, 8); m32(m, 3);
    m->from = start = m->n;
    m8(m, chance(95) ? 1 : below(256)); m8(m, 0); m8(m, class); m8(m, kind); m32(m, 0);
    for (uint32_t i = below(5); i > 0; i--) {
        size = chance(60) ? below(9) : below(40);
        m16(m, PICK(tags, 65536)); m16(m, chance(93) ? 4 + size : below(8));
        m_random(m, size);
        while ((m->n - start) % 4 != 0 && chance(97))       /* the padding */
            m8(m, 0);
    }
    if (chance(10))
        m_random(m, 1 + below(4));                          /* a parameter cut short */
    size = m->n - start;
    m_set16(m, start + 6, chance(92) ? size : below(64));
    m_set16(m, start - 14, 16 + size);
    while ((m->n - start) % 4 != 0)
        m8(m, 0);
    m_ip_end(m);
}

/* ------------------------------------------------------------------ syslog, SSH, HSRP, Kerberos 4, Loopback */

/* A priority of any number of digits (three at most make one), between its signs or not, then the message. */
static void make_syslog(struct made_packet *m)
{
    m_udp(m, 514, 514);
    m8(m, chance(95) ? '<' : 32 + below(95));
    if (chance(50)) {
        uint32_t priority = below(200);
        if (priority > 99)
            m8(m, '0' + priority / 100);
        if (priority > 9)
            m8(m, '0' + priority / 10 % 10);
        m8(m, '0' + priority % 10);
    } else {
        for (uint32_t i = below(6); i > 0; i--)
            m8(m, '0' + below(10));
    }
    m8(m, chance(93) ? '>' : 32 + below(95));
    if (chance(85))
        m_text(m, below(40));
    m_udp_end(m);
}

/* A version line that ends as it should, with half of its end, with none, or on something else; then what follows. */
static void make_ssh(struct made_packet *m)
{
    static const char *ends[] = {"\r\n", "\r\n", "\n", "\r", "\r", "", "\rx", "\r\r\n", "\t\r\n"};
    m_ip(m, 6);
    m16(m, 1024 + below(60000)); m16(m, 22);
    m_random(m, 8);
    m8(m, 0x50); m8(m, 0x18);
    m_random(m, 4); m16(m, 0);
    m->from = m->n;
    for (const char *c = chance(95) ? "SSH-" : "SSH+"; *c; c++)
        m8(m, (uint8_t)*c);
    for (uint32_t i = below(30); i > 0; i--)
        m8(m, 32 + below(95));
    for (const char *c = ends[below(sizeof ends / sizeof ends[0])]; *c; c++)
        m8(m, (uint8_t)*c);
    if (chance(20))
        m_random(m, 1 + below(20));
    m_ip_end(m);
}

/* ------------------------------------------------------------------ RESP */

/* A length in text and its line's end: the one given, or now and then another, at an edge of what an int holds, of what
 * the printer takes for « null » and « negative », or of no digit. */
static void m_resp_length(struct made_packet *m, uint32_t length)
{
    static const char *edges[] = {"-1", "-1", "-2", "-0", "-", "", "2147483639", "2147483640", "2147483646", "2147483647",
                                  "2147483648", "2147483649", "2147483650", "21474836470", "-2147483647",
                                  "-2147483648", "-2147483649", "99999999999", "00", "0x1", " 1"};
    static const char *ends[] = {"\r", "\n", "\n\r", "\rx", "x\n", ""};
    char text[16];
    snprintf(text, sizeof text, "%u", length);
    for (const char *c = chance(75) ? text : edges[below(sizeof edges / sizeof edges[0])]; *c; c++)
        m8(m, (uint8_t)*c);
    for (const char *c = chance(94) ? "\r\n" : ends[below(sizeof ends / sizeof ends[0])]; *c; c++)
        m8(m, (uint8_t)*c);
}

static void m_resp_value(struct made_packet *m, int depth)
{
    static const char ops[] = "+-:";
    uint32_t kind = below(100), n;
    if (kind < 30) {                                        /* a line: simple string, error, integer */
        m8(m, (uint8_t)ops[below(3)]);
        m_text(m, below(20));
        m8(m, '\r'); m8(m, '\n');
    } else if (kind < 65) {                                 /* a bulk string */
        n = below(24);
        m8(m, '$'); m_resp_length(m, n);
        m_text(m, n);
        m8(m, '\r'); m8(m, chance(95) ? '\n' : below(256));
    } else if (kind < 90 && depth < 3) {                    /* an array */
        n = below(4);
        m8(m, '*'); m_resp_length(m, n);
        while (n--)
            m_resp_value(m, depth + 1);
    } else {                                                /* a line of its own words */
        m_text(m, below(20));
        m8(m, chance(50) ? '\r' : '\n');
        if (chance(50))
            m8(m, '\n');
    }
}

static void make_resp(struct made_packet *m)
{
    m_ip(m, 6);
    m16(m, 1024 + below(60000)); m16(m, 6379);
    m_random(m, 8);
    m8(m, 0x50); m8(m, 0x18);
    m_random(m, 4); m16(m, 0);
    m->from = m->n;
    for (uint32_t i = 1 + below(4); i > 0; i--)
        m_resp_value(m, 0);
    m_short(m);
    m_ip_end(m);
}

static void make_hsrp(struct made_packet *m)
{
    static const uint16_t states[] = {0, 1, 2, 4, 8, 16};
    m_udp(m, 1985, 1985);
    m8(m, chance(95) ? 0 : below(256));
    m8(m, chance(90) ? below(3) : below(256));
    m8(m, PICK(states, 256));
    m_random(m, 4);                                         /* the times, the priority, the group */
    m8(m, chance(80) ? 0 : below(256));
    uint32_t text = chance(50) ? 8 : below(8);              /* the password: its eight bytes, or NULs after it */
    for (uint32_t i = 0; i < 8; i++)
        m8(m, i < text ? 33 + below(94) : 0);
    m_random(m, 4);
    if (chance(20))
        m_random(m, 1 + below(8));
    m_udp_end(m);
}

/* A text and its NUL; now and then without it. */
static void m_string(struct made_packet *m, uint32_t most)
{
    for (uint32_t i = below(most + 1); i > 0; i--)
        m8(m, chance(95) ? 33 + below(94) : 1 + below(255));
    if (chance(97))
        m8(m, 0);
}

static void make_kerberos(struct made_packet *m)
{
    static const uint16_t types[] = {2, 4, 4, 6, 8, 10, 10, 12};
    static const uint16_t versions[] = {4, 4, 4, 4, 4, 4, 4, 1, 2, 3, 5, 106, 107};
    uint32_t type = PICK(types, 256) & 0xfe, little = below(2);
    m_udp(m, 750, 750);
    m8(m, PICK(versions, 256));
    m8(m, type | little);
    if (type == 6) {                                        /* the version of the key, the realm, two lengths */
        m8(m, below(256));
        m_string(m, 10);
        m_random(m, 2 + below(12));
    } else {                                                /* the name, the instance, the realm */
        for (int i = 0; i < 3; i++)
            m_string(m, 10);
        if (type == 2) {                                    /* the time, the life, the service and its instance */
            m_random(m, 5);
            m_string(m, 10);
            m_string(m, 10);
        } else if (type == 10) {                            /* the time, the code in the message's order, its text */
            uint32_t code = chance(85) ? below(12) : below(65536);
            m_random(m, 4);
            m8(m, little ? code : code >> 8);
            m8(m, little ? code >> 8 : code);
            m_random(m, 2);
            m_string(m, 20);
        } else {                                            /* the times and the versions, a length, what it counts */
            m_random(m, 12);
            m_random(m, below(20));
        }
    }
    m_udp_end(m);
}

/* The octets to skip, all of them, fewer than said, or all there is; then a message, or none. */
static void make_loopback(struct made_packet *m)
{
    uint32_t skip = chance(40) ? 0 : chance(60) ? 8 * below(4) : below(30), function = chance(92) ? 1 + below(2) : below(65536);
    m_ethernet(m, 0x9000);
    m8(m, skip); m8(m, chance(97) ? 0 : 1);
    m_random(m, chance(85) ? skip : below(skip + 1));
    if (chance(80)) {
        m8(m, function); m8(m, function >> 8);
        m_random(m, function == 1 ? 2 : 6);
        m_random(m, below(16));
    } else if (chance(40)) {
        m_random(m, 1);
    }
}

/* ------------------------------------------------------------------ Zephyr: fields of text, each ended by a NUL */

static void m_zfield(struct made_packet *m, const char *text)
{
    while (*text)
        m8(m, (uint8_t)*text++);
    m8(m, 0);
}
#define ZFIELD(list) m_zfield(m, list[below((uint32_t)(sizeof list / sizeof list[0]))])

/* A number as Zephyr writes it, in base 16: with 0x or not, now and then with a sign, blanks, other characters, or none. */
static void m_znumber(struct made_packet *m, uint32_t v)
{
    static const char *starts[] = {"0x", "0x", "0x", "0x", "0X", "", "", " ", "-", "+0x", "\t-0x"};
    static const char *odd[] = {"", "x", "0x", "-", "FFFFFFFFFFFFFFFFFFFF", "-FFFFFFFFFFFFFFFFFFFF", "100000005", "5 ", "5g"};
    char text[32];
    if (chance(8)) {
        ZFIELD(odd);
        return;
    }
    const char *start = starts[chance(75) ? 0 : below(sizeof starts / sizeof starts[0])];
    snprintf(text, sizeof text, chance(50) ? "%s%08X" : "%s%x", start, v);
    m_zfield(m, text);
}

/* A field of a text no table holds: short, empty, in capitals, or now and then longer than the printer's 256 bytes. */
static void m_ztext(struct made_packet *m)
{
    for (uint32_t i = chance(20) ? 0 : chance(6) ? 240 + below(40) : 1 + below(12); i > 0; i--)
        m8(m, chance(50) ? 'A' + below(26) : chance(95) ? 33 + below(94) : 1 + below(255));
    m8(m, 0);
}

/* A notice whose class, instance and opcode are those the printer names, in agreement most of the time. */
static void make_zephyr(struct made_packet *m)
{
    static const char *versions[] = {"ZEPH0.2", "ZEPH0.2", "ZEPH0.2", "ZEPH0.2", "ZEPH0.2", "ZEPH0.2", "ZEPH0.2", "ZEPH0.21",
                                     "ZEPH0.1", "ZEPH", "ZEPI0.2", "ZEP"};
    static const char *classes[] = {"USER_LOCATE", "ZEPHYR_ADMIN", "ZEPHYR_CTL", "ZEPHYR_CTL", "ZEPHYR_CTL", "ZEPHYR_CTL",
                                    "HM_CTL", "HM_STAT", "WG_CTL", "LOGIN", "LOGIN", "MESSAGE"};
    static const char *located[] = {"USER_HIDE", "USER_UNHIDE", "LOCATE"};
    static const char *instances[] = {"CLIENT", "CLIENT", "CLIENT", "HM", "REALM", "REALM", "SERVER"};
    static const char *client[] = {"SUBSCRIBE", "SUBSCRIBE", "SUBSCRIBE_NODEFS", "UNSUBSCRIBE", "GIMME", "GIMMEDEFS", "CLEARSUB", "Other"};
    static const char *realm[] = {"ADD_SUBSCRIBE", "REQ_SUBSCRIBE", "RLM_SUBSCRIBE", "RLM_UNSUBSCRIBE", "OTHER"};
    static const char *login[] = {"USER_FLUSH", "NONE", "OPSTAFF", "REALM-VISIBLE", "REALM-ANNOUNCED", "NET-VISIBLE", "NET-ANNOUNCED", "OTHER"};
    static const char *acks[] = {"SENT", "SENT", "LOST", "Not Sent", ""};
    uint32_t kind = chance(90) ? below(9) : below(300);
    const char *class = classes[below(sizeof classes / sizeof classes[0])];
    int from_server = chance(50);
    m_udp(m, from_server ? 2103 : 2104, from_server ? 2104 : 2103);
    ZFIELD(versions);
    m_znumber(m, chance(80) ? 17 : below(40));
    m_znumber(m, kind);
    m_ztext(m);                                        /* the notice's identifier */
    for (int i = 0; i < 3; i++)                             /* port, authentication, its length */
        m_znumber(m, below(65536));
    m_ztext(m);
    if (chance(12))
        m_ztext(m);
    else
        m_zfield(m, class);
    if (class[0] == 'Z' && class[7] == 'C') {               /* ZEPHYR_CTL: the instance says which opcodes follow */
        const char *instance = instances[below(sizeof instances / sizeof instances[0])];
        m_zfield(m, instance);
        if (instance[0] == 'C')
            ZFIELD(client);
        else if (instance[0] == 'R')
            ZFIELD(realm);
        else
            m_ztext(m);
    } else if (class[0] == 'H' && class[3] == 'S') {
        m_zfield(m, chance(80) ? "HMST_CLIENT" : "HMST_OTHER");
        m_zfield(m, chance(80) ? "GIMMESTATS" : "OTHER");
    } else {
        m_ztext(m);
        if (class[0] == 'U')
            ZFIELD(located);
        else if (class[0] == 'L')
            ZFIELD(login);
        else
            m_ztext(m);
    }
    m_ztext(m); m_ztext(m); m_ztext(m);      /* sender, recipient, format */
    m_znumber(m, (uint32_t)next64()); m_znumber(m, (uint32_t)next64());
    m_ztext(m);
    if (kind == 5 && chance(90))                            /* an acknowledgement's word */
        ZFIELD(acks);
    for (uint32_t i = chance(80) ? 3 : below(4); i > 0; i--) /* a subscription: class, instance, recipient */
        m_ztext(m);
    m_udp_end(m);
}

/* ------------------------------------------------------------------ AODV, over IPv4 and over IPv6 */

/* An extension: a hello interval, of four bytes as it should or not, or a type the printer does not know; now and then cut. */
static void m_aodv_extension(struct made_packet *m)
{
    uint32_t n = chance(75) ? 4 : below(9);
    m8(m, chance(80) ? 1 : (uint32_t)next64());
    m8(m, chance(85) ? n : below(9));
    m_random(m, chance(85) ? n : below(n + 1));
}

/* Upstream's tests have no AODV over IPv6, whose messages the printer reads with other structures. */
static void make_aodv(struct made_packet *m)
{
    static const uint16_t types[] = {1, 1, 2, 2, 3, 3, 4, 16, 17, 18, 19};
    int six = chance(60);
    uint32_t type = PICK(types, 256), wide = six || type >= 16 ? 16 : 4, udp, items;
    if (six) {
        m_ethernet(m, 0x86dd);
        m32(m, 0x60000000); m16(m, 0); m8(m, 17); m8(m, 1 + below(255));
        m_random(m, 32);
        udp = m->n;
        m16(m, 654); m16(m, 654); m16(m, 0); m16(m, 0);
        m->from = m->n;
    } else {
        m_udp(m, 654, 654);
        udp = m->n - 8;
    }
    m8(m, type);
    switch (type) {
    case 1: case 16:                                        /* a route request: flags, hops, identifier, two addresses */
        m_random(m, chance(92) ? 15 + 2 * wide : below(15 + 2 * wide));
        break;
    case 2: case 17:                                        /* a route reply */
        m_random(m, chance(92) ? 11 + 2 * wide : below(11 + 2 * wide));
        break;
    case 3: case 18:                                        /* a route error: a count, and that many destinations */
        items = below(5);
        m_random(m, 2);
        m8(m, chance(85) ? items : below(8));
        m_random(m, items * (wide + 4));
        if (chance(15))
            m_random(m, below(wide + 4));
        break;
    default:
        m_random(m, below(6));
    }
    if (type != 3 && type != 18 && chance(60))
        m_aodv_extension(m);
    if (six) {
        m_set16(m, 18, m->n - 54);
        m_set16(m, udp + 4, m->n - udp);
    } else
        m_udp_end(m);
    if (chance(10))                                         /* a UDP length that ends before the message does */
        m_set16(m, udp + 4, 8 + below(m->n - udp - 7));
}

/* ------------------------------------------------------------------ ForCES, over SCTP */

/* A TLV: its type, its length with the header, now and then another; m_tlv_end() sets it and pads to four bytes. */
static uint32_t m_tlv(struct made_packet *m, uint32_t type)
{
    m16(m, chance(96) ? type : (uint32_t)next64()); m16(m, 0);
    return m->n - 4;
}

static void m_tlv_end(struct made_packet *m, uint32_t at)
{
    uint32_t length = m->n - at;
    m_set16(m, at + 2, chance(95) ? length : chance(60) ? below(length + 8) : (uint32_t)next64());
    while ((m->n - at) % 4 != 0)
        m8(m, 0);
}

static void m_forces_path(struct made_packet *m, int depth)
{
    static const uint16_t inner[] = {0x0110, 0x0112, 0x0113, 0x0114, 0x0114, 0x0114, 0x0114};
    uint32_t at = m_tlv(m, 0x0110), ids = below(4), flags = chance(70) ? 0 : chance(50) ? 0x8000 : 0x4000, type, data;
    m16(m, flags); m16(m, chance(94) ? ids : below(9));
    for (uint32_t i = 0; i < ids; i++)
        m32(m, chance(70) ? 1 + below(9) : (uint32_t)next64());
    if (flags == 0x8000) {                                  /* a key: its identifier and a full-data TLV */
        data = m_tlv(m, 0x0111);
        m32(m, 1 + below(9));
        type = m_tlv(m, 0x0112); m_random(m, 4 * below(4)); m_tlv_end(m, type);
        m_tlv_end(m, data);
    } else if (flags == 0x4000) {                           /* a table's range */
        data = m_tlv(m, 0x0117); m32(m, below(9)); m32(m, below(99)); m_tlv_end(m, data);
    }
    type = PICK(inner, 65536);
    if (type == 0x0110 && depth < 3)
        m_forces_path(m, depth + 1);
    else {
        data = m_tlv(m, type == 0x0110 ? 0x0114 : type);
        if (type == 0x0112 || type == 0x0113)
            m_random(m, 1 + below(16));
        else {                                              /* a result: its code, three bytes reserved */
            m8(m, chance(70) ? below(0x1a) : (uint32_t)next64());
            m_random(m, chance(92) ? 3 : below(8));
        }
        m_tlv_end(m, data);
    }
    m_tlv_end(m, at);
}

/* A message on an LFB and one or two operations. No packet of upstream's tests has the response to a commit (13). */
static void make_forces(struct made_packet *m)
{
    static const uint8_t toms[] = {3, 4, 5, 0x13, 0x13, 0x13, 0x14};
    static const uint8_t ops[][4] = {{1, 2, 5, 12}, {7, 8, 7, 8}, {11, 11, 11, 11}, {3, 4, 6, 13}, {13, 13, 13, 13}, {3, 13, 13, 6},
                                     {9, 10, 9, 10}};
    uint32_t kind = below(7), chunk, head, lfb, op;
    m_ip(m, 132);
    m16(m, 6704 + below(3)); m16(m, 1024 + below(60000)); m32(m, (uint32_t)next64()); m32(m, 0);
    chunk = m->n;
    m8(m, 0); m8(m, 3); m16(m, 0);
    m32(m, (uint32_t)next64()); m16(m, below(8)); m16(m, below(99)); m32(m, 21 + below(3));
    m->from = head = m->n;
    m8(m, chance(90) ? 0x10 : (uint32_t)next64()); m8(m, toms[kind]); m16(m, 0);
    m_random(m, 20);
    lfb = m_tlv(m, 0x1000);
    m32(m, chance(80) ? 1 + below(2) : (uint32_t)next64()); m32(m, 1 + below(3));
    for (uint32_t i = 1 + below(2); i > 0; i--) {
        op = m_tlv(m, ops[kind][below(4)]);
        m_forces_path(m, 0);
        m_tlv_end(m, op);
    }
    m_tlv_end(m, lfb);
    m_set16(m, head + 2, chance(96) ? (m->n - head) / 4 : below(64));
    m_set16(m, chunk + 2, m->n - chunk);
    m_ip_end(m);
}

/* ------------------------------------------------------------------ the units that have a shape */

struct shape { const char *unit; void (*make)(struct made_packet *); };

static const struct shape shapes[] = {
    {"arp", make_arp},
    {"bootp", make_bootp},
    {"lldp", make_lldp},
    {"ripng", make_ripng},
    {"rpki_rtr", make_rpki_rtr},
    {"timed", make_timed},
    {"vqp", make_vqp},
    {"lwres", make_lwres},
    {"slow", make_slow},
    {"cdp", make_cdp},
    {"eigrp", make_eigrp},
    {"lmp", make_lmp},
    {"wb", make_wb},
    {"dvmrp", make_dvmrp},
    {"igrp", make_igrp},
    {"m3ua", make_m3ua},
    {"syslog", make_syslog},
    {"ssh", make_ssh},
    {"resp", make_resp},
    {"hsrp", make_hsrp},
    {"kerberos", make_kerberos},
    {"loopback", make_loopback},
    {"zephyr", make_zephyr},
    {"aodv", make_aodv},
    {"forces", make_forces},
};
