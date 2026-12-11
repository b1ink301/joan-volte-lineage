package org.joan.ims;

import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * SMS over IMS, 3GPP TS 24.341: the state between the platform's SMS
 * dispatcher and the SIP user agent.
 *
 * <p>A text is not one exchange but two. Sending: our MESSAGE carries an
 * RP-DATA and is answered 202; the verdict arrives later, as a MESSAGE
 * <em>from</em> the network carrying RP-ACK or RP-ERROR, matched to ours
 * by the RP message reference. Receiving mirrors it: the network's
 * MESSAGE carries RP-DATA, we answer 200 at once, and only when the
 * platform has stored the text do we send our own MESSAGE with the
 * RP-ACK. A SIP 2xx therefore never means "delivered" in either
 * direction, and nothing here reports success on one.
 *
 * <p>Host-testable: no Android imports. The SIP side is {@link Wire} and
 * the platform side is {@link Sink}. Nothing is logged but counts and
 * codes -- never a number, never a body.
 *
 * <p><b>Not exercised against a live core.</b> Written from the
 * specifications with no SIM to hand; see doc-ko/07.
 */
final class JoanSms {
    private JoanSms() {}

    /** The MIME type of a 3GPP relay-layer body, TS 24.341 5.3.1.2. */
    static final String CONTENT_TYPE = "application/vnd.3gpp.sms";

    /* What became of a text we were asked to send. */
    static final int SENT = 0;
    /** Refused for good; retrying the same thing will not help. */
    static final int FAILED = 1;
    /** Nothing came back; the same text may be tried again. */
    static final int RETRY = 2;
    /** IMS cannot carry it at all; the platform should use CS. */
    static final int FALLBACK = 3;

    /** The SIP user agent, as far as SMS needs it. */
    interface Wire {
        /**
         * Send one MESSAGE and wait for its final response.
         *
         * @return the final status code, 0 when none arrived, or -1 when
         *         there is no registration to send it on
         */
        int send(String requestUri, byte[] body, String inReplyTo);

        /** The home network domain, for building a service-centre URI. */
        String realm();
    }

    /** The platform's SMS dispatcher. */
    interface Sink {
        /** The verdict on a text handed to {@link #submit}. */
        void sendResult(int token, int tpRef, int outcome, int rpCause);

        /**
         * A text or a status report arrived.
         *
         * @param pdu service-centre address followed by the TPDU, the
         *            layout the platform's own parser expects
         * @return false when the platform would not take it
         */
        boolean received(int token, byte[] pdu, boolean statusReport);
    }

    private static final class Mo {
        final int token;
        final int tpRef;
        Mo(int token, int tpRef) {
            this.token = token;
            this.tpRef = tpRef;
        }
    }

    private static final class Mt {
        final int rpRef;
        final String replyUri;
        final String callId;
        Mt(int rpRef, String replyUri, String callId) {
            this.rpRef = rpRef;
            this.replyUri = replyUri;
            this.callId = callId;
        }
    }

    /**
     * How long to wait for the RP-ACK after the 2xx. TS 24.011 puts timer
     * TR1M between 35 and 45 seconds.
     */
    static volatile long sAckTimeoutMs = 40_000L;

    private static volatile boolean sEnabled;
    private static volatile Wire sWire;
    private static volatile Sink sSink;

    private static final ConcurrentHashMap<Integer, Mo> MO =
            new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<Integer, Mt> MT =
            new ConcurrentHashMap<>();
    /* RP references are one octet and are ours to choose. Starting from
     * the clock rather than zero keeps a restart from reusing the
     * references of exchanges the network may still be finishing. */
    private static final AtomicInteger RP_REF =
            new AtomicInteger((int) (System.nanoTime() & 0xff));
    private static final AtomicInteger MT_TOKEN = new AtomicInteger(1);

    private static volatile ScheduledExecutorService sExec;

    private static ScheduledExecutorService exec() {
        ScheduledExecutorService e = sExec;
        if (e == null) {
            synchronized (JoanSms.class) {
                e = sExec;
                if (e == null) {
                    e = Executors.newSingleThreadScheduledExecutor(r -> {
                        Thread t = new Thread(r, "joan-sms");
                        t.setDaemon(true);
                        return t;
                    });
                    sExec = e;
                }
            }
        }
        return e;
    }

    /**
     * Whether SMS over IMS is offered on this carrier.
     *
     * <p>Advertising {@code +g.3gpp.smsip} moves the subscriber's texts
     * onto this path. On a network that still delivers them over the
     * signalling it always has, that is a risk taken for nothing -- so
     * the default is off, and on only where there is no other path. LG U+
     * (450-06) retired its CS network, which makes it the one carrier
     * here where a handset without this receives no texts at all.
     *
     * <p>Keyed on the PLMN itself and not on the carrier profile key:
     * {@code JoanCarrierProfile.carrierKey} still answers {@code LGU.KR}
     * for every unmapped MNC under MCC 450, and reading that would turn
     * this on for subscribers of the other two Korean carriers.
     *
     * @param override 1 forces it on, 0 forces it off, anything else
     *                 leaves the carrier default
     */
    static boolean policy(String mcc, String mnc, int override) {
        if (override == 1) {
            return true;
        }
        if (override == 0) {
            return false;
        }
        return "450".equals(mcc) && ("06".equals(mnc) || "006".equals(mnc));
    }

    static void setEnabled(boolean on) {
        sEnabled = on;
    }

    static boolean enabled() {
        return sEnabled;
    }

    static void setWire(Wire w) {
        sWire = w;
    }

    static void setSink(Sink s) {
        sSink = s;
    }

    /**
     * The service centre as a Request-URI.
     *
     * <p>TS 24.341 5.3.1.2 wants the PSI of the service centre, and
     * where the card holds none, a URI built from the service-centre
     * number: a SIP URI in the home domain with {@code user=phone}, the
     * same shape a dialled number takes. A national number needs a
     * {@code phone-context} to be a valid telephone-subscriber at all
     * (RFC 3966 section 5.1.5).
     *
     * @return null when the number has no digits
     */
    static String smscUri(String number, String realm) {
        byte[] enc = JoanSmsRp.address(number);
        String n = JoanSmsRp.number(enc);
        if (n == null) {
            return null;
        }
        boolean intl = n.charAt(0) == '+';
        if (realm == null || realm.isEmpty()) {
            return intl ? "tel:" + n : null;
        }
        return intl
                ? "sip:" + n + "@" + realm + ";user=phone"
                : "sip:" + n + ";phone-context=" + realm + "@" + realm
                        + ";user=phone";
    }

    /**
     * The service centre the platform passed with a send, or null.
     *
     * <p>ImsSmsDispatcher hands it over as the hex of the PDU's own
     * service-centre prefix -- length, type of address, BCD -- and passes
     * null when the text names none, which is the usual case. A plain
     * dialable number is accepted too, since nothing in the interface
     * promises the hex form.
     */
    static String smscFromPlatform(String smsc) {
        if (smsc == null || smsc.isEmpty()) {
            return null;
        }
        String n = JoanSmsRp.number(JoanSmsRp.unhex(smsc));
        if (n != null) {
            return n;
        }
        return JoanSmsRp.number(JoanSmsRp.address(smsc));
    }

    /**
     * The service centre as the radio layer reports it from the card.
     *
     * <p>The value is the modem's AT+CSCA answer passed through:
     * {@code "+821012345678",145} -- the number in quotes, then the type
     * of address. The type must be cut off before the digits are read,
     * or its own digits are taken as the end of the number.
     */
    static String smscFromRil(String ril) {
        if (ril == null) {
            return null;
        }
        String v = ril.trim();
        int q1 = v.indexOf('"');
        int q2 = q1 < 0 ? -1 : v.indexOf('"', q1 + 1);
        if (q2 > q1) {
            v = v.substring(q1 + 1, q2);
        } else {
            int comma = v.indexOf(',');
            if (comma >= 0) {
                v = v.substring(0, comma);
            }
        }
        return JoanSmsRp.number(JoanSmsRp.address(v));
    }

    /**
     * Send one SMS-SUBMIT.
     *
     * @param tpRef the platform's message reference, echoed in the result
     * @param smsc  service-centre number, digits with an optional '+'
     * @param tpdu  the SMS-SUBMIT as the platform built it
     */
    static void submit(final int token, final int tpRef, final String smsc,
                       final byte[] tpdu) {
        final Wire wire = sWire;
        if (!sEnabled || wire == null) {
            report(token, tpRef, FALLBACK, -1);
            return;
        }
        final String uri = smscUri(smsc, wire.realm());
        if (uri == null) {
            /* No service centre is not a reason to lose the text: CS
             * signalling does not need us to know one. */
            JoanTrace.note("sms mo no service centre; fallback");
            report(token, tpRef, FALLBACK, -1);
            return;
        }
        final int ref = RP_REF.incrementAndGet() & 0xff;
        final byte[] body = JoanSmsRp.dataMo(ref, smsc, tpdu);
        if (body == null) {
            JoanTrace.note("sms mo unencodable len="
                    + (tpdu == null ? -1 : tpdu.length));
            report(token, tpRef, FAILED, -1);
            return;
        }
        /* Registered before the send: the RP-ACK is a separate request
         * and nothing orders it after our 202. */
        MO.put(ref, new Mo(token, tpRef));
        exec().execute(() -> {
            int status = wire.send(uri, body, null);
            JoanTrace.note("sms mo ref=" + ref + " status=" + status);
            if (status >= 200 && status < 300) {
                exec().schedule(() -> {
                    Mo late = MO.remove(ref);
                    if (late != null) {
                        JoanTrace.note("sms mo ref=" + ref + " no rp-ack");
                        report(late.token, late.tpRef, FAILED, -1);
                    }
                }, sAckTimeoutMs, TimeUnit.MILLISECONDS);
                return;
            }
            Mo mo = MO.remove(ref);
            if (mo == null) {
                return;                     /* already settled by an RP reply */
            }
            int outcome;
            if (status < 0) {
                outcome = FALLBACK;         /* not registered */
            } else if (status == 0 || status == 408 || status >= 500) {
                outcome = RETRY;
            } else {
                /* A 4xx is the network declining this route, not this
                 * text. Where CS exists the text can still go. */
                outcome = FALLBACK;
            }
            report(mo.token, mo.tpRef, outcome, -1);
        });
    }

    /**
     * A MESSAGE with a relay-layer body arrived. The SIP 200 has already
     * been sent by the caller; this decides what the body means.
     *
     * @param replyUri where our RP-ACK goes: the P-Asserted-Identity of
     *                 the request, TS 24.341 5.3.2.4
     * @param callId   the request's Call-ID, for In-Reply-To
     * @return false when the body is not a relay message we understand
     */
    static boolean onMessage(byte[] body, String replyUri, String callId) {
        JoanSmsRp.Message m = JoanSmsRp.decode(body);
        if (m == null) {
            JoanTrace.note("sms rx undecodable len="
                    + (body == null ? -1 : body.length));
            return false;
        }
        if (m.mti == JoanSmsRp.MTI_ACK_MT || m.mti == JoanSmsRp.MTI_ERROR_MT) {
            Mo mo = MO.remove(m.ref);
            boolean ok = m.mti == JoanSmsRp.MTI_ACK_MT;
            JoanTrace.note("sms mo ref=" + m.ref
                    + (ok ? " rp-ack" : " rp-error cause=" + m.cause)
                    + (mo == null ? " (no pending send)" : ""));
            if (mo != null) {
                report(mo.token, mo.tpRef, ok ? SENT : FAILED,
                        ok ? -1 : m.cause);
            }
            return true;
        }
        /* RP-DATA: a text, or a status report for one we sent. */
        final int token = MT_TOKEN.getAndIncrement();
        MT.put(token, new Mt(m.ref, replyUri, callId));
        byte[] pdu = new byte[m.originator.length + m.tpdu.length];
        System.arraycopy(m.originator, 0, pdu, 0, m.originator.length);
        System.arraycopy(m.tpdu, 0, pdu, m.originator.length, m.tpdu.length);
        boolean report = (m.tpdu[0] & 0x03) == 0x02;
        JoanTrace.note("sms mt ref=" + m.ref + " len=" + m.tpdu.length
                + (report ? " status-report" : ""));
        Sink sink = sSink;
        boolean taken = false;
        try {
            taken = sink != null && sink.received(token, pdu, report);
        } catch (Throwable t) {
            JoanTrace.note("sms mt sink " + t.getClass().getSimpleName());
        }
        if (!taken) {
            acknowledge(token, JoanSmsRp.CAUSE_TEMPORARY_FAILURE);
        }
        return true;
    }

    /**
     * The platform's verdict on a delivered text.
     *
     * @param cause 0 when it was stored, otherwise the RP-Cause to refuse
     *              it with
     */
    static void acknowledge(int token, final int cause) {
        final Mt mt = MT.remove(token);
        final Wire wire = sWire;
        if (mt == null || wire == null) {
            return;
        }
        if (mt.replyUri == null || mt.replyUri.isEmpty()) {
            JoanTrace.note("sms mt ref=" + mt.rpRef + " nowhere to ack");
            return;
        }
        final byte[] body = cause == 0 ? JoanSmsRp.ackMo(mt.rpRef)
                : JoanSmsRp.errorMo(mt.rpRef, cause);
        exec().execute(() -> {
            int status = wire.send(mt.replyUri, body, mt.callId);
            JoanTrace.note("sms mt ref=" + mt.rpRef
                    + (cause == 0 ? " rp-ack" : " rp-error cause=" + cause)
                    + " status=" + status);
        });
    }

    private static void report(int token, int tpRef, int outcome, int cause) {
        Sink sink = sSink;
        if (sink == null) {
            return;
        }
        try {
            sink.sendResult(token, tpRef, outcome, cause);
        } catch (Throwable t) {
            JoanTrace.note("sms result sink " + t.getClass().getSimpleName());
        }
    }

    /** Forget every exchange in flight; for tests and for a lost binding. */
    static void reset() {
        MO.clear();
        MT.clear();
    }

    static int pendingMo() {
        return MO.size();
    }

    static int pendingMt() {
        return MT.size();
    }
}
