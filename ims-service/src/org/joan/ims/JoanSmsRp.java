package org.joan.ims;

/**
 * The SMS relay layer, 3GPP TS 24.011 section 7.3 and 8.2.
 *
 * <p>SMS over IMS (TS 24.341) carries exactly what SMS over the CS domain
 * carries: an RP-layer message, as the body of a SIP MESSAGE with
 * {@code Content-Type: application/vnd.3gpp.sms}. The transfer-layer PDU
 * inside it (SMS-SUBMIT, SMS-DELIVER, the reports) is the platform's to
 * build and parse; this class only wraps and unwraps it.
 *
 * <p>Host-testable: no Android imports. Nothing here logs, because every
 * byte it touches is either someone's message or someone's number.
 *
 * <p>The message type octet depends on direction, which is the one thing
 * in this layer that is easy to get backwards:
 *
 * <pre>
 *   RP-DATA   MS to network 0   network to MS 1
 *   RP-ACK    MS to network 2   network to MS 3
 *   RP-ERROR  MS to network 4   network to MS 5
 *   RP-SMMA   MS to network 6
 * </pre>
 */
final class JoanSmsRp {
    private JoanSmsRp() {}

    static final int MTI_DATA_MO = 0;
    static final int MTI_DATA_MT = 1;
    static final int MTI_ACK_MO = 2;
    static final int MTI_ACK_MT = 3;
    static final int MTI_ERROR_MO = 4;
    static final int MTI_ERROR_MT = 5;

    /** RP-User-Data information element identifier, TS 24.011 8.2.5.3. */
    private static final int IEI_USER_DATA = 0x41;

    /* RP-Cause values this stack originates, TS 24.011 table 8.4. */
    /** Memory capacity exceeded: the handset has no room for the message. */
    static final int CAUSE_MEMORY_EXCEEDED = 22;
    /** Temporary failure: the platform would not take it; try again. */
    static final int CAUSE_TEMPORARY_FAILURE = 41;
    /** Message not compatible with the short message protocol state. */
    static final int CAUSE_INVALID_MESSAGE = 95;
    /** Protocol error, unspecified. */
    static final int CAUSE_PROTOCOL_ERROR = 111;

    /** One decoded network-to-MS relay message. */
    static final class Message {
        /** {@link #MTI_DATA_MT}, {@link #MTI_ACK_MT} or {@link #MTI_ERROR_MT}. */
        final int mti;
        /** RP-Message-Reference, 0..255. */
        final int ref;
        /**
         * The originator address exactly as it sat in the element --
         * length octet, type of address, BCD digits -- or a single zero
         * octet when the element was empty. This is byte for byte the
         * service-centre prefix of a RIL-format PDU, which is why it is
         * kept encoded.
         */
        final byte[] originator;
        /** The transfer-layer PDU, or null when the message carried none. */
        final byte[] tpdu;
        /** RP-Cause value for an RP-ERROR, otherwise -1. */
        final int cause;

        Message(int mti, int ref, byte[] originator, byte[] tpdu, int cause) {
            this.mti = mti;
            this.ref = ref;
            this.originator = originator;
            this.tpdu = tpdu;
            this.cause = cause;
        }
    }

    /**
     * RP-DATA from the handset: one SMS-SUBMIT on its way to the service
     * centre.
     *
     * <p>TS 24.011 7.3.1.2. The originator address is present and empty
     * in this direction -- the network knows who we are -- and the
     * destination is the service centre, not the person being texted;
     * their number is inside the TPDU.
     *
     * @param smsc service-centre number: digits with an optional leading
     *             '+'. Anything else in it is ignored.
     * @return the encoded message, or null when the inputs cannot be
     *         encoded (no digits, an address too long, a TPDU over the
     *         one-octet length the element allows)
     */
    static byte[] dataMo(int ref, String smsc, byte[] tpdu) {
        byte[] da = address(smsc);
        if (da == null || tpdu == null || tpdu.length == 0
                || tpdu.length > 255) {
            return null;
        }
        byte[] out = new byte[2 + 1 + da.length + 1 + tpdu.length];
        int i = 0;
        out[i++] = (byte) MTI_DATA_MO;
        out[i++] = (byte) ref;
        out[i++] = 0;                       /* RP-Originator: empty */
        System.arraycopy(da, 0, out, i, da.length);
        i += da.length;
        out[i++] = (byte) tpdu.length;
        System.arraycopy(tpdu, 0, out, i, tpdu.length);
        return out;
    }

    /**
     * RP-ACK from the handset: the message the network delivered was
     * taken.
     *
     * <p>Carries a minimal SMS-DELIVER-REPORT as RP-User-Data. TS 24.011
     * makes the element optional, but TS 23.040 9.2.2.1a expects the
     * report, and a service centre that looks for it retries the
     * delivery when it is missing.
     */
    static byte[] ackMo(int ref) {
        return new byte[] {
            (byte) MTI_ACK_MO, (byte) ref,
            (byte) IEI_USER_DATA, 2,
            0x00,                           /* TP-MTI: SMS-DELIVER-REPORT */
            0x00,                           /* TP-PI: nothing optional */
        };
    }

    /** RP-ERROR from the handset: the delivered message was not taken. */
    static byte[] errorMo(int ref, int cause) {
        return new byte[] {
            (byte) MTI_ERROR_MO, (byte) ref,
            1, (byte) (cause & 0x7f),
        };
    }

    /**
     * Decode a relay message the network sent.
     *
     * @return null for anything that is not a well-formed network-to-MS
     *         RP-DATA, RP-ACK or RP-ERROR. A truncated element is a
     *         refusal, never a best effort: a short read here would hand
     *         the platform a PDU that is not the one that was sent.
     */
    static Message decode(byte[] b) {
        if (b == null || b.length < 2) {
            return null;
        }
        int mti = b[0] & 0x07;
        int ref = b[1] & 0xff;
        int i = 2;
        switch (mti) {
            case MTI_DATA_MT: {
                /* RP-Originator (LV), RP-Destination (LV, empty),
                 * RP-User-Data (LV). */
                if (i >= b.length) {
                    return null;
                }
                int oaLen = b[i] & 0xff;
                if (i + 1 + oaLen > b.length) {
                    return null;
                }
                byte[] oa = new byte[1 + oaLen];
                System.arraycopy(b, i, oa, 0, oa.length);
                i += 1 + oaLen;
                if (i >= b.length) {
                    return null;
                }
                int daLen = b[i] & 0xff;
                i += 1 + daLen;
                if (i >= b.length) {
                    return null;
                }
                int udLen = b[i++] & 0xff;
                if (udLen == 0 || i + udLen > b.length) {
                    return null;
                }
                byte[] tpdu = new byte[udLen];
                System.arraycopy(b, i, tpdu, 0, udLen);
                return new Message(mti, ref, oa, tpdu, -1);
            }
            case MTI_ACK_MT:
                return new Message(mti, ref, null, userData(b, i), -1);
            case MTI_ERROR_MT: {
                /* RP-Cause is LV: a length, the cause value, and an
                 * optional diagnostic octet. */
                if (i >= b.length) {
                    return null;
                }
                int cLen = b[i++] & 0xff;
                if (cLen < 1 || i + cLen > b.length) {
                    return null;
                }
                int cause = b[i] & 0x7f;
                i += cLen;
                return new Message(mti, ref, null, userData(b, i), cause);
            }
            default:
                return null;
        }
    }

    /** The optional trailing RP-User-Data (TLV), or null. */
    private static byte[] userData(byte[] b, int i) {
        if (i + 2 > b.length || (b[i] & 0xff) != IEI_USER_DATA) {
            return null;
        }
        int len = b[i + 1] & 0xff;
        if (len == 0 || i + 2 + len > b.length) {
            return null;
        }
        byte[] ud = new byte[len];
        System.arraycopy(b, i + 2, ud, 0, len);
        return ud;
    }

    /**
     * A number as an RP address element: length, type of address, then
     * the digits as swapped-nibble BCD (TS 24.011 8.2.5.1, TS 24.008
     * 10.5.4.7).
     *
     * <p>Type of address is 0x91 (international, ISDN numbering plan)
     * when the number is written with a '+', and 0x81 (unknown type,
     * ISDN plan) otherwise.
     */
    static byte[] address(String number) {
        if (number == null) {
            return null;
        }
        boolean intl = false;
        StringBuilder digits = new StringBuilder();
        for (int k = 0; k < number.length(); k++) {
            char c = number.charAt(k);
            if (c == '+' && digits.length() == 0) {
                intl = true;
            } else if (c >= '0' && c <= '9') {
                digits.append(c);
            }
        }
        int n = digits.length();
        /* The element is at most 11 octets of value: one for the type and
         * ten of BCD, which is twenty digits. */
        if (n == 0 || n > 20) {
            return null;
        }
        int bcd = (n + 1) / 2;
        byte[] out = new byte[2 + bcd];
        out[0] = (byte) (1 + bcd);
        out[1] = (byte) (intl ? 0x91 : 0x81);
        for (int k = 0; k < bcd; k++) {
            int lo = digits.charAt(2 * k) - '0';
            int hi = 2 * k + 1 < n ? digits.charAt(2 * k + 1) - '0' : 0x0f;
            out[2 + k] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    /**
     * The number in an encoded address element, as digits with a leading
     * '+' when it is international. Accepts the element with its length
     * octet, which is how both the RP layer and the platform's
     * service-centre prefix carry it.
     *
     * @return null when the element is empty or malformed
     */
    static String number(byte[] lv) {
        if (lv == null || lv.length < 3) {
            return null;
        }
        int len = lv[0] & 0xff;
        if (len < 2 || 1 + len > lv.length) {
            return null;
        }
        StringBuilder sb = new StringBuilder();
        if ((lv[1] & 0x70) == 0x10) {
            sb.append('+');
        }
        for (int k = 2; k < 1 + len; k++) {
            int lo = lv[k] & 0x0f;
            int hi = (lv[k] >> 4) & 0x0f;
            if (lo > 9) {
                return null;
            }
            sb.append((char) ('0' + lo));
            if (hi == 0x0f) {
                if (k != len) {
                    return null;            /* filler before the end */
                }
                break;
            }
            if (hi > 9) {
                return null;
            }
            sb.append((char) ('0' + hi));
        }
        return sb.length() > (sb.charAt(0) == '+' ? 1 : 0)
                ? sb.toString() : null;
    }

    /** Hex digits to bytes; null when the text is not whole octets of hex. */
    static byte[] unhex(String hex) {
        if (hex == null || (hex.length() & 1) != 0) {
            return null;
        }
        byte[] out = new byte[hex.length() / 2];
        for (int k = 0; k < out.length; k++) {
            int hi = Character.digit(hex.charAt(2 * k), 16);
            int lo = Character.digit(hex.charAt(2 * k + 1), 16);
            if (hi < 0 || lo < 0) {
                return null;
            }
            out[k] = (byte) ((hi << 4) | lo);
        }
        return out;
    }
}
