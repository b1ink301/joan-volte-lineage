package org.joan.ims;

import java.util.ArrayList;
import java.util.List;

/**
 * The ISIM's own files, under ADF_ISIM (TS 31.103).
 *
 * <p>The framework already exposes these through {@code getIsimImpi},
 * {@code getIsimDomain}, {@code getIsimImpu} and {@code getIsimPcscf},
 * and when it finds an ISIM those are the right answer. This exists for
 * when it does not: EF_DIR now tells us whether the card actually holds
 * an ISIM, and a card that has one while the framework reports
 * {@code impi=absent} is a case worth being able to read directly rather
 * than falling back to identities derived from the IMSI.
 *
 * <p>Parsing follows AOSP's {@code IsimUiccRecords.isimTlvToString}: walk
 * the record's TLVs, take tag {@code 0x80}, decode UTF-8. All of it is
 * static and takes bytes, so the host tests exercise it with no card.
 */
final class JoanIsim {

    /** File identifiers under ADF_ISIM, TS 31.103 4.2. */
    static final int EF_IMPI = 0x6F02;
    static final int EF_DOMAIN = 0x6F03;
    static final int EF_IMPU = 0x6F04;
    static final int EF_IST = 0x6F07;
    static final int EF_PCSCF = 0x6F09;

    /** TS 31.103: every one of these files wraps its value in tag 0x80. */
    static final int TAG_VALUE = 0x80;

    /** EF_IST service numbers we act on, TS 31.103 4.2.7. */
    static final int IST_PCSCF_ADDRESS = 5;

    private JoanIsim() {}

    /** The tag-0x80 value of a record, or null. */
    static byte[] tag80(byte[] record) {
        if (record == null) {
            return null;
        }
        int i = 0;
        while (i + 1 < record.length) {
            int tag = record[i] & 0xff;
            int len = record[i + 1] & 0xff;
            if (tag == 0xff || tag == 0x00) {
                return null;          /* padding: nothing more in here */
            }
            if (i + 2 + len > record.length) {
                return null;
            }
            if (tag == TAG_VALUE) {
                byte[] out = new byte[len];
                System.arraycopy(record, i + 2, out, 0, len);
                return out;
            }
            i += 2 + len;
        }
        return null;
    }

    /** The tag-0x80 value as text, or null. AOSP decodes these UTF-8. */
    static String text(byte[] record) {
        byte[] v = tag80(record);
        if (v == null || v.length == 0) {
            return null;
        }
        try {
            String s = new String(v, "UTF-8").trim();
            return s.isEmpty() ? null : s;
        } catch (java.io.UnsupportedEncodingException e) {
            return null;
        }
    }

    /**
     * One EF_PCSCF record as an address or a name.
     *
     * <p>TS 31.103 4.2.8 puts an address-type byte first -- 00 FQDN, 01
     * IPv4, 02 IPv6 -- and AOSP hands the whole value back as a string
     * without stripping it, leaving consumers to cope. We strip it when
     * it is present and the remainder still reads as text, and otherwise
     * return the value untouched, because cards are also found storing a
     * bare {@code sip:} URI with no type byte at all.
     *
     * <p>Whatever comes back is only a candidate: it still has to satisfy
     * {@code JoanImsDiscovery.literal} or {@code isHostname} before
     * anything is done with it, so a misread here costs a dropped entry
     * rather than a lookup for nonsense.
     */
    static String pcscf(byte[] record) {
        byte[] v = tag80(record);
        if (v == null || v.length == 0) {
            return null;
        }
        int off = 0;
        int type = v[0] & 0xff;
        if (v.length > 1 && (type == 0x00 || type == 0x01 || type == 0x02)) {
            off = 1;
        }
        try {
            String s = new String(v, off, v.length - off, "UTF-8").trim();
            if (s.isEmpty()) {
                return null;
            }
            if (s.regionMatches(true, 0, "sip:", 0, 4)) {
                s = s.substring(4);
            }
            return s.isEmpty() ? null : s;
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * Whether EF_IST marks a service available.
     *
     * <p>TS 31.103 4.2.7: services are numbered from 1, eight to a byte,
     * least significant bit first. Service n therefore lives in byte
     * {@code (n-1)/8} at bit {@code (n-1)%8}.
     *
     * <p>A short or absent table answers false, which is the useful
     * direction: it means "do not claim this service exists", never "skip
     * the file we were going to read anyway".
     */
    static boolean istService(byte[] ist, int service) {
        if (ist == null || service < 1) {
            return false;
        }
        int index = (service - 1) / 8;
        int bit = (service - 1) % 8;
        if (index >= ist.length) {
            return false;
        }
        return ((ist[index] >> bit) & 1) == 1;
    }

    /** Non-null, non-empty strings from a set of records, in order. */
    static List<String> texts(List<byte[]> records) {
        List<String> out = new ArrayList<>();
        if (records == null) {
            return out;
        }
        for (byte[] r : records) {
            String s = text(r);
            if (s != null && !out.contains(s)) {
                out.add(s);
            }
        }
        return out;
    }

    /** Most public identities one registration cycle will offer. */
    static final int IMPU_LADDER_MAX = 4;

    /** The label an operator puts in front of its emergency-only host. */
    private static final String EMERGENCY_LABEL = "sos.";

    /** The user part of a SIP URI, or null when it has none. */
    static String sipUser(String uri) {
        if (uri == null || uri.length() < 5
                || !uri.regionMatches(true, 0, "sip:", 0, 4)) {
            return null;
        }
        int at = uri.indexOf('@');
        if (at <= 4) {
            return null;
        }
        return uri.substring(4, at);
    }

    /** The host of a SIP URI, lower-cased, or null when it has none. */
    static String sipHost(String uri) {
        if (sipUser(uri) == null) {
            return null;
        }
        int from = uri.indexOf('@') + 1;
        int end = uri.length();
        for (int i = from; i < uri.length(); i++) {
            char c = uri.charAt(i);
            if (c == ':' || c == ';' || c == '?') {
                end = i;
                break;
            }
        }
        if (end <= from) {
            return null;
        }
        String host = uri.substring(from, end).toLowerCase(java.util.Locale.ROOT);
        for (int i = 0; i < host.length(); i++) {
            char c = host.charAt(i);
            boolean ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
                    || c == '.' || c == '-';
            if (!ok) {
                return null;
            }
        }
        return host;
    }

    /**
     * Whether a card record can stand in a REGISTER's To and From: a SIP
     * URI with a user and a host, and nothing that could end the header
     * line it is written into. A tel URI is a public identity too, but
     * not one a registration is addressed to.
     */
    static boolean registrable(String uri) {
        if (uri == null || uri.length() > 255 || sipHost(uri) == null) {
            return false;
        }
        for (int i = 0; i < uri.length(); i++) {
            char c = uri.charAt(i);
            if (c <= 0x20 || c > 0x7e || c == '<' || c == '>' || c == '"') {
                return false;
            }
        }
        return true;
    }

    /** Whether a host is the emergency-only one ({@code sos.<home>}). */
    static boolean emergencyHost(String host) {
        return host != null && host.startsWith(EMERGENCY_LABEL)
                && host.length() > EMERGENCY_LABEL.length();
    }

    private static void addOnce(List<String> out, String uri) {
        for (String have : out) {
            if (have.equalsIgnoreCase(uri)) {
                return;
            }
        }
        out.add(uri);
    }

    /**
     * The card's public identities in the order an ordinary registration
     * should offer them.
     *
     * <p>TS 31.103 gives the first EF_IMPU record two jobs: it is the
     * identity an emergency registration uses, and the default when no
     * other record is selected. On a card whose operator keeps a
     * separate emergency host those two pull apart: the first record
     * names that host, and an ordinary registration needs another
     * identity. LG U+ is such an operator: the first
     * record names {@code sos.lte-lguplus.co.kr}, and a REGISTER
     * addressed to it is answered 403 with "NOT FOUND HOSTNAME FOR PUID"
     * (2026-12-15, both P-CSCFs, every attempt). Taking record one for
     * everything was right for every card met before that one and wrong
     * for it.
     *
     * <p>So: ordinary identities first, in the card's own order; then
     * the emergency identity's user at the host without its label, and
     * at the home domain, for a card that lists nothing else; then the
     * emergency identity as written, which is what used to be sent. A
     * card with no emergency host comes out in exactly the order it went
     * in, so nothing changes for the networks that already register.
     *
     * @param card   EF_IMPU, in record order
     * @param domain EF_DOMAIN, or null
     */
    static List<String> impuLadder(List<String> card, String domain) {
        List<String> out = new ArrayList<>();
        if (card == null || card.isEmpty()) {
            return out;
        }
        String home = domain == null ? ""
                : domain.trim().toLowerCase(java.util.Locale.ROOT);
        for (String u : card) {
            if (registrable(u) && !emergencyHost(sipHost(u))) {
                addOnce(out, u);
            }
        }
        for (String u : card) {
            if (!registrable(u) || !emergencyHost(sipHost(u))) {
                continue;
            }
            String plain = sipHost(u).substring(EMERGENCY_LABEL.length());
            addOnce(out, "sip:" + sipUser(u) + "@" + plain);
            if (!home.isEmpty() && !home.equals(plain)) {
                addOnce(out, "sip:" + sipUser(u) + "@" + home);
            }
        }
        for (String u : card) {
            if (registrable(u)) {
                addOnce(out, u);
            }
        }
        if (out.isEmpty()) {
            /* Nothing a REGISTER can be addressed to. Hand back what the
             * card listed first, which is what was sent before there was
             * a choice, rather than turn "odd" into "nothing". */
            String first = card.get(0);
            if (first != null && !first.trim().isEmpty()) {
                out.add(first.trim());
            }
        }
        while (out.size() > IMPU_LADDER_MAX) {
            out.remove(out.size() - 1);
        }
        return out;
    }

    /**
     * What a public identity looks like, without saying whose it is: the
     * scheme, how the user part is written, and the host relative to the
     * home domain. The user part is a subscriber's number and is never
     * written to a trace; the host is the operator's name and is what a
     * refused registration is usually arguing about.
     */
    static String impuShape(String uri, String domain) {
        if (uri == null || uri.isEmpty()) {
            return "none";
        }
        int colon = uri.indexOf(':');
        if (colon <= 0 || colon > 4) {
            return "other";
        }
        String scheme = uri.substring(0, colon).toLowerCase(java.util.Locale.ROOT);
        for (int i = 0; i < scheme.length(); i++) {
            char c = scheme.charAt(i);
            if (c < 'a' || c > 'z') {
                return "other"; // not a scheme: say nothing of what it is
            }
        }
        int at = uri.indexOf('@');
        String user = at > colon ? uri.substring(colon + 1, at)
                : uri.substring(colon + 1);
        int semi = user.indexOf(';');
        if (semi >= 0) {
            user = user.substring(0, semi);
        }
        boolean plus = user.startsWith("+");
        String digits = plus ? user.substring(1) : user;
        boolean numeric = !digits.isEmpty();
        for (int i = 0; i < digits.length() && numeric; i++) {
            char c = digits.charAt(i);
            numeric = c >= '0' && c <= '9';
        }
        String who = numeric ? (plus ? "+" : "d") + digits.length() : "x";
        if (at < 0) {
            return scheme + ":" + who;
        }
        String host = sipHost(uri);
        String home = domain == null ? ""
                : domain.trim().toLowerCase(java.util.Locale.ROOT);
        String where;
        if (host == null) {
            where = "x";
        } else if (!home.isEmpty() && host.equals(home)) {
            where = "home";
        } else if (!home.isEmpty() && host.equals(EMERGENCY_LABEL + home)) {
            where = "sos.home";
        } else {
            where = host.length() <= 64 && !longNumber(host) ? host : "x";
        }
        return scheme + ":" + who + "@" + where;
    }

    /** Whether a string carries a run of digits long enough to be a number. */
    private static boolean longNumber(String s) {
        int run = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            run = (c >= '0' && c <= '9') ? run + 1 : 0;
            if (run >= 6) {
                return true;
            }
        }
        return false;
    }

    /**
     * Whether a registration attempt ended with the registrar refusing
     * the identity it was addressed to, on the unprotected REGISTER --
     * the two answers a different public identity can change.
     */
    static boolean impuRefused(String result) {
        return result != null && (result.contains("reg1=403 ")
                || result.contains("reg1=404 "));
    }
}
