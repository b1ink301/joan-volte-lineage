package org.joan.ims;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.SocketAddress;
import java.net.SocketTimeoutException;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

/**
 * SMS over IMS, offline. Three layers, each against the production
 * source: the relay-layer codec, the exchange state in JoanSms, and the
 * MESSAGE path through the real user agent on a memory-only socket.
 *
 * None of this is evidence about a carrier. It pins what the code does,
 * so that the first live trace is read against known behaviour.
 */
public final class TestJoanSms {
    private static int fail;

    private static void check(boolean ok, String what) {
        System.out.println((ok ? "ok   " : "FAIL ") + what);
        if (!ok) {
            fail++;
        }
    }

    private static byte[] hex(String h) {
        return JoanSmsRp.unhex(h.replace(" ", ""));
    }

    private static String hex(byte[] b) {
        if (b == null) {
            return "null";
        }
        StringBuilder sb = new StringBuilder();
        for (byte x : b) {
            sb.append(String.format("%02x", x & 0xff));
        }
        return sb.toString();
    }

    /* A short SMS-SUBMIT with an octet above 0x7f in it, so that any
     * path that squeezes the body through US-ASCII shows up. */
    private static final byte[] SUBMIT =
            hex("01 00 0b 91 28 01 21 43 65 f7 00 00 03 c8 f2 9c");
    private static final byte[] DELIVER =
            hex("04 0b 91 28 01 21 43 65 f7 00 00 62 21 11 61 00 00 63 02 c8 f2");

    public static void main(String[] args) throws Exception {
        rp();
        policy();
        exchange();
        throughTheUa();
        if (fail != 0) {
            System.out.println("sms tests: FAIL " + fail);
            System.exit(1);
        }
        System.out.println("sms tests: all passed");
    }

    /* ---- relay layer ------------------------------------------------ */

    private static void rp() {
        check("07912801214365f7".equals(hex(JoanSmsRp.address("+82101234567"))),
                "an international number is type 0x91, swapped BCD, F-padded");
        check("03818967".equals(hex(JoanSmsRp.address("9876"))),
                "a number written without + is type 0x81");
        check(JoanSmsRp.address("") == null && JoanSmsRp.address("+") == null
                        && JoanSmsRp.address(null) == null,
                "no digits is no address");
        check(JoanSmsRp.address("123456789012345678901") == null,
                "more than twenty digits does not fit the element");
        check("+82101234567".equals(
                        JoanSmsRp.number(hex("07 91 28 01 21 43 65 f7"))),
                "an address element decodes back to the number");
        check(JoanSmsRp.number(hex("03 91 f8 21")) == null,
                "a filler nibble before the last octet is refused");
        check(JoanSmsRp.number(hex("07 91 28 01")) == null,
                "an element shorter than its length octet is refused");

        byte[] mo = JoanSmsRp.dataMo(0x2a, "+82101234567", SUBMIT);
        check(("00" + "2a" + "00" + "07912801214365f7" + "10" + hex(SUBMIT))
                        .equals(hex(mo)),
                "MO RP-DATA: type 0, ref, empty originator, the service "
                        + "centre as destination, then the TPDU");
        check(JoanSmsRp.dataMo(1, null, SUBMIT) == null
                        && JoanSmsRp.dataMo(1, "+821", new byte[0]) == null
                        && JoanSmsRp.dataMo(1, "+821", new byte[256]) == null,
                "MO RP-DATA refuses a missing centre and an unencodable TPDU");
        check("022a41020000".equals(hex(JoanSmsRp.ackMo(0x2a))),
                "MO RP-ACK is type 2 and carries a deliver report");
        check("042a0116".equals(hex(JoanSmsRp.errorMo(0x2a,
                        JoanSmsRp.CAUSE_MEMORY_EXCEEDED))),
                "MO RP-ERROR is type 4 with a one-octet cause");

        byte[] mt = hex("01 07 07 91 28 01 21 43 65 f7 00 15" + hex(DELIVER));
        JoanSmsRp.Message m = JoanSmsRp.decode(mt);
        check(m != null && m.mti == JoanSmsRp.MTI_DATA_MT && m.ref == 7
                        && "07912801214365f7".equals(hex(m.originator))
                        && Arrays.equals(DELIVER, m.tpdu),
                "MT RP-DATA gives the ref, the centre still encoded, and "
                        + "the TPDU untouched");
        check(JoanSmsRp.decode(Arrays.copyOf(mt, mt.length - 1)) == null,
                "a TPDU shorter than its length octet is refused, not "
                        + "truncated");
        JoanSmsRp.Message ack = JoanSmsRp.decode(hex("03 2a"));
        check(ack != null && ack.mti == JoanSmsRp.MTI_ACK_MT && ack.ref == 0x2a
                        && ack.tpdu == null,
                "a bare MT RP-ACK decodes");
        JoanSmsRp.Message ackUd = JoanSmsRp.decode(hex("03 2a 41 02 01 00"));
        check(ackUd != null && "0100".equals(hex(ackUd.tpdu)),
                "an MT RP-ACK with a submit report keeps it");
        JoanSmsRp.Message err = JoanSmsRp.decode(hex("05 2a 01 1c"));
        check(err != null && err.mti == JoanSmsRp.MTI_ERROR_MT
                        && err.cause == 28,
                "MT RP-ERROR gives the cause");
        JoanSmsRp.Message errDiag = JoanSmsRp.decode(hex("05 2a 02 9c 00"));
        check(errDiag != null && errDiag.cause == 28,
                "a diagnostic octet and the extension bit do not change it");
        check(JoanSmsRp.decode(hex("00 01 00 00 00")) == null
                        && JoanSmsRp.decode(hex("02 01")) == null
                        && JoanSmsRp.decode(hex("06 01")) == null
                        && JoanSmsRp.decode(hex("01")) == null
                        && JoanSmsRp.decode(null) == null,
                "MS-to-network types and fragments are not accepted as "
                        + "network messages");
        check(JoanSmsRp.unhex("abc") == null && JoanSmsRp.unhex("zz") == null,
                "odd-length and non-hex text is not hex");
    }

    /* ---- policy and service centre ---------------------------------- */

    private static void policy() {
        check(JoanSms.policy("450", "06", -1),
                "LG U+ (450-06) is on by default: it has no other path");
        check(!JoanSms.policy("450", "05", -1)
                        && !JoanSms.policy("450", "08", -1)
                        && !JoanSms.policy("450", "02", -1)
                        && !JoanSms.policy("450", "11", -1),
                "SKT and KT stay off by default");
        check(!JoanSms.policy("450", "04", -1)
                        && !JoanSms.policy("310", "260", -1)
                        && !JoanSms.policy(null, null, -1),
                "an unmapped Korean MNC, another country and no SIM are off");
        check("LGU.KR".equals(JoanCarrierProfile.carrierKey("450", "05")),
                "(the legacy carrier key still says LGU.KR for SKT, which "
                        + "is why the policy does not read it)");
        check(JoanSms.policy("450", "05", 1) && !JoanSms.policy("450", "06", 0),
                "the override wins in both directions");

        check("sip:+82101234567@ims.example;user=phone".equals(
                        JoanSms.smscUri("+82101234567", "ims.example")),
                "an international centre is a SIP URI in the home domain");
        check("sip:0101234;phone-context=ims.example@ims.example;user=phone"
                        .equals(JoanSms.smscUri("0101234", "ims.example")),
                "a national centre carries a phone-context");
        check("tel:+82101234567".equals(JoanSms.smscUri("+82101234567", null))
                        && JoanSms.smscUri("0101234", null) == null
                        && JoanSms.smscUri("", "ims.example") == null,
                "without a realm only an international number can be a URI");
        check("+82101234567".equals(JoanSms.smscFromRil(
                        "\"+82101234567\",145")),
                "the radio layer's quoted form loses its type-of-address");
        check("+82101234567".equals(JoanSms.smscFromRil("+82101234567,145"))
                        && "+82101234567".equals(
                                JoanSms.smscFromRil("+82101234567")),
                "unquoted forms too");
        check(JoanSms.smscFromRil(null) == null
                        && JoanSms.smscFromRil("\"\",129") == null,
                "an empty centre is none");
        check("+82101234567".equals(
                        JoanSms.smscFromPlatform("07912801214365f7"))
                        && "+82101234567".equals(
                                JoanSms.smscFromPlatform("+82101234567"))
                        && JoanSms.smscFromPlatform(null) == null,
                "the platform's hex prefix and a plain number both read");
    }

    /* ---- the exchange, with a scripted wire -------------------------- */

    private static final class FakeWire implements JoanSms.Wire {
        final BlockingQueue<Object[]> sent = new LinkedBlockingQueue<>();
        volatile int status = 202;
        volatile String realm = "ims.example";
        volatile Runnable beforeReturn;

        @Override
        public int send(String uri, byte[] body, String inReplyTo) {
            sent.add(new Object[] {uri, body, inReplyTo});
            Runnable r = beforeReturn;
            if (r != null) {
                r.run();
            }
            return status;
        }

        @Override
        public String realm() {
            return realm;
        }
    }

    private static final class FakeSink implements JoanSms.Sink {
        final BlockingQueue<int[]> results = new LinkedBlockingQueue<>();
        final BlockingQueue<Object[]> received = new LinkedBlockingQueue<>();
        volatile boolean take = true;

        @Override
        public void sendResult(int token, int tpRef, int outcome, int cause) {
            results.add(new int[] {token, tpRef, outcome, cause});
        }

        @Override
        public boolean received(int token, byte[] pdu, boolean report) {
            received.add(new Object[] {token, pdu, report});
            return take;
        }
    }

    private static int[] result(FakeSink s) throws Exception {
        return s.results.poll(3, TimeUnit.SECONDS);
    }

    private static void exchange() throws Exception {
        FakeWire wire = new FakeWire();
        FakeSink sink = new FakeSink();
        JoanSms.reset();
        JoanSms.setWire(wire);
        JoanSms.setSink(sink);

        /* Off: nothing goes on the wire and the platform is told to use
         * the path it always had. */
        JoanSms.setEnabled(false);
        JoanSms.submit(11, 5, "+82101234567", SUBMIT);
        int[] r = result(sink);
        check(r != null && r[0] == 11 && r[2] == JoanSms.FALLBACK
                        && wire.sent.isEmpty(),
                "disabled: a send falls back and nothing is transmitted");

        JoanSms.setEnabled(true);
        JoanSms.submit(12, 6, null, SUBMIT);
        r = result(sink);
        check(r != null && r[2] == JoanSms.FALLBACK && wire.sent.isEmpty(),
                "no service centre: fallback, not a lost text");

        /* The normal send: 202, then the RP-ACK as its own MESSAGE. */
        JoanSms.submit(13, 7, "+82101234567", SUBMIT);
        Object[] tx = wire.sent.poll(3, TimeUnit.SECONDS);
        check(tx != null && "sip:+82101234567@ims.example;user=phone"
                        .equals(tx[0]) && tx[2] == null,
                "a send goes to the service centre, with no In-Reply-To");
        byte[] body = tx == null ? new byte[2] : (byte[]) tx[1];
        int ref = body[1] & 0xff;
        check(body[0] == 0 && hex(body).endsWith(hex(SUBMIT)),
                "and carries the TPDU inside an MO RP-DATA");
        check(sink.results.poll(300, TimeUnit.MILLISECONDS) == null
                        && JoanSms.pendingMo() == 1,
                "a 202 alone reports nothing: it is not a delivery");
        check(JoanSms.onMessage(new byte[] {3, (byte) ref}, null, "x"),
                "the network's RP-ACK is understood");
        r = result(sink);
        check(r != null && r[0] == 13 && r[1] == 7 && r[2] == JoanSms.SENT
                        && JoanSms.pendingMo() == 0,
                "and only then is the text reported sent, with the "
                        + "platform's own reference");

        /* RP-ERROR carries the cause through. */
        JoanSms.submit(14, 8, "+82101234567", SUBMIT);
        tx = wire.sent.poll(3, TimeUnit.SECONDS);
        ref = ((byte[]) tx[1])[1] & 0xff;
        JoanSms.onMessage(new byte[] {5, (byte) ref, 1, 38}, null, "x");
        r = result(sink);
        check(r != null && r[2] == JoanSms.FAILED && r[3] == 38,
                "an RP-ERROR fails the text and keeps the cause");

        /* The RP-ACK may overtake the 202. */
        wire.beforeReturn = () -> {
            Object[] last = wire.sent.peek();
            JoanSms.onMessage(new byte[] {3, ((byte[]) last[1])[1]},
                    null, "x");
        };
        JoanSms.submit(15, 9, "+82101234567", SUBMIT);
        r = result(sink);
        check(r != null && r[2] == JoanSms.SENT,
                "an RP-ACK that arrives before the 202 still settles it");
        check(sink.results.poll(300, TimeUnit.MILLISECONDS) == null,
                "exactly once");
        wire.beforeReturn = null;
        wire.sent.clear();

        /* SIP-level outcomes. */
        int[][] cases = {
            {-1, JoanSms.FALLBACK}, {0, JoanSms.RETRY}, {408, JoanSms.RETRY},
            {503, JoanSms.RETRY}, {403, JoanSms.FALLBACK},
            {404, JoanSms.FALLBACK},
        };
        boolean all = true;
        for (int[] c : cases) {
            wire.status = c[0];
            JoanSms.submit(20, 1, "+82101234567", SUBMIT);
            r = result(sink);
            all &= r != null && r[2] == c[1];
        }
        wire.status = 202;
        wire.sent.clear();
        check(all && JoanSms.pendingMo() == 0,
                "unregistered and 4xx fall back; silence, 408 and 5xx retry");

        /* No RP-ACK ever comes. */
        JoanSms.sAckTimeoutMs = 150;
        JoanSms.submit(21, 2, "+82101234567", SUBMIT);
        r = result(sink);
        check(r != null && r[0] == 21 && r[2] == JoanSms.FAILED
                        && JoanSms.pendingMo() == 0,
                "a 202 with no RP-ACK behind it ends as a failure");
        JoanSms.sAckTimeoutMs = 40_000L;
        wire.sent.clear();

        check(JoanSms.onMessage(new byte[] {3, 0x55}, null, "x")
                        && sink.results.isEmpty(),
                "an RP-ACK for nothing we sent is accepted and ignored");
        check(!JoanSms.onMessage(new byte[] {0x7f}, null, "x"),
                "a body that is not a relay message is reported as such");

        /* Receiving. */
        byte[] mt = hex("01 07 07 91 28 01 21 43 65 f7 00 15" + hex(DELIVER));
        JoanSms.onMessage(mt, "sip:ipsmgw@ims.example", "cid-1");
        Object[] rx = sink.received.poll(3, TimeUnit.SECONDS);
        check(rx != null && !((Boolean) rx[2])
                        && ("07912801214365f7" + hex(DELIVER))
                                .equals(hex((byte[]) rx[1])),
                "a delivered text reaches the platform as centre + TPDU");
        check(wire.sent.poll(300, TimeUnit.MILLISECONDS) == null
                        && JoanSms.pendingMt() == 1,
                "nothing is acknowledged until the platform says so");
        JoanSms.acknowledge((Integer) rx[0], 0);
        tx = wire.sent.poll(3, TimeUnit.SECONDS);
        check(tx != null && "sip:ipsmgw@ims.example".equals(tx[0])
                        && "cid-1".equals(tx[2])
                        && "020741020000".equals(hex((byte[]) tx[1])),
                "the RP-ACK goes to the gateway that delivered it, "
                        + "In-Reply-To its Call-ID, with the network's ref");
        JoanSms.acknowledge((Integer) rx[0], 0);
        check(wire.sent.poll(300, TimeUnit.MILLISECONDS) == null,
                "a second acknowledgement of the same text sends nothing");

        JoanSms.onMessage(mt, "sip:ipsmgw@ims.example", "cid-2");
        rx = sink.received.poll(3, TimeUnit.SECONDS);
        JoanSms.acknowledge((Integer) rx[0], JoanSmsRp.CAUSE_MEMORY_EXCEEDED);
        tx = wire.sent.poll(3, TimeUnit.SECONDS);
        check(tx != null && "04070116".equals(hex((byte[]) tx[1])),
                "a full store is refused with RP-ERROR memory exceeded");

        sink.take = false;
        JoanSms.onMessage(mt, "sip:ipsmgw@ims.example", "cid-3");
        tx = wire.sent.poll(3, TimeUnit.SECONDS);
        check(tx != null && "04070129".equals(hex((byte[]) tx[1])),
                "a platform that will not take the text gets it retried: "
                        + "RP-ERROR temporary failure");
        sink.take = true;
        sink.received.clear();

        byte[] report = hex("01 09 07 91 28 01 21 43 65 f7 00 03 02 07 00");
        JoanSms.onMessage(report, "sip:ipsmgw@ims.example", "cid-4");
        rx = sink.received.poll(3, TimeUnit.SECONDS);
        check(rx != null && (Boolean) rx[2],
                "an SMS-STATUS-REPORT is handed over as a report");
        JoanSms.reset();
    }

    /* ---- through the real user agent --------------------------------- */

    private static final Class<?> UA = JoanSipUa.class;

    private static Field field(String n) throws Exception {
        Field f = UA.getDeclaredField(n);
        f.setAccessible(true);
        return f;
    }

    private static void set(String n, Object v) throws Exception {
        field(n).set(null, v);
    }

    /** Keeps what was sent as bytes: the body must survive unchanged. */
    private static final class ByteWire extends DatagramSocket {
        final BlockingQueue<byte[]> sent = new LinkedBlockingQueue<>();

        ByteWire() throws Exception {
            super((SocketAddress) null);
        }

        @Override
        public void send(DatagramPacket p) throws IOException {
            sent.add(Arrays.copyOfRange(p.getData(), p.getOffset(),
                    p.getOffset() + p.getLength()));
        }

        @Override
        public void receive(DatagramPacket p) throws IOException {
            throw new SocketTimeoutException("offline empty");
        }
    }

    private static ByteWire ua() throws Exception {
        set("sReg", true);
        set("sCall", false);
        set("sId", new JoanSipBuilder.Id("private@ims.example",
                "sip:joan@ims.example", "ims.example", "127.0.0.1",
                40010, 40011, ""));
        set("sPublicId", "sip:joan@ims.example");
        set("sServiceRoute", "<sip:orig@scscf.ims.example;lr>");
        set("sSecVerify", null);
        set("sPani", null);
        set("sTcpPeer", null);
        set("sTcpClient", null);
        set("sReplyTcp", false);
        set("sPcscf", InetAddress.getLoopbackAddress());
        set("sPcscfPortS", 5060);
        ((Map<?, ?>) field("sSmsSeen").get(null)).clear();
        ByteWire w = new ByteWire();
        set("sSockC", w);
        set("sSockS", null);
        return w;
    }

    private static void inbound(String rx) throws Exception {
        Method m = UA.getDeclaredMethod("handleInbound", String.class);
        m.setAccessible(true);
        m.invoke(null, rx);
    }

    private static String latin1(byte[] b) {
        return new String(b, StandardCharsets.ISO_8859_1);
    }

    private static String message(String cid, int cseq, String type,
                                  byte[] body, String pai) {
        return "MESSAGE sip:joan@127.0.0.1:40011 SIP/2.0\r\n"
                + "Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK" + cid + "\r\n"
                + "From: <sip:smsc@ims.example>;tag=net\r\n"
                + "To: <sip:joan@ims.example>\r\n"
                + "Call-ID: " + cid + "\r\n"
                + "CSeq: " + cseq + " MESSAGE\r\n"
                + (pai == null ? "" : "P-Asserted-Identity: " + pai + "\r\n")
                + "Content-Type: " + type + "\r\n"
                + "Content-Length: " + body.length + "\r\n\r\n"
                + latin1(body);
    }

    private static String statusLine(byte[] pkt) {
        String s = latin1(pkt);
        return s.substring(0, s.indexOf("\r\n"));
    }

    private static void throughTheUa() throws Exception {
        final FakeSink sink = new FakeSink();
        JoanSms.reset();
        JoanSms.setSink(sink);
        JoanSms.setWire(new JoanSms.Wire() {
            @Override
            public int send(String uri, byte[] body, String inReplyTo) {
                return JoanSipUa.sendSms(uri, body, inReplyTo);
            }

            @Override
            public String realm() {
                return JoanSipUa.homeRealm();
            }
        });
        JoanSipUa.sSmsWaitsMs = new int[] {450, 450};
        byte[] mt = hex("01 07 07 91 28 01 21 43 65 f7 00 15" + hex(DELIVER));

        /* Off: MESSAGE is what it was before this existed. */
        ByteWire w = ua();
        JoanSms.setEnabled(false);
        JoanSipBuilder.setRegisterSmsIp(false);
        inbound(message("off-1", 1, JoanSms.CONTENT_TYPE, mt, null));
        byte[] reply = w.sent.poll(2, TimeUnit.SECONDS);
        check(reply != null && statusLine(reply).startsWith("SIP/2.0 501")
                        && sink.received.isEmpty(),
                "disabled: an inbound MESSAGE is still 501 and goes nowhere");
        w.sent.clear();

        JoanSms.setEnabled(true);
        JoanSipBuilder.setRegisterSmsIp(true);

        /* Receiving through the UA. */
        w = ua();
        inbound(message("mt-1", 1, JoanSms.CONTENT_TYPE, mt,
                "<sip:ipsmgw@ims.example>"));
        reply = w.sent.poll(2, TimeUnit.SECONDS);
        check(reply != null && statusLine(reply).equals("SIP/2.0 200 OK")
                        && latin1(reply).contains("Call-ID: mt-1\r\n")
                        && latin1(reply).contains("CSeq: 1 MESSAGE\r\n"),
                "an inbound text is answered 200 on its own transaction");
        Object[] rx = sink.received.poll(2, TimeUnit.SECONDS);
        check(rx != null && ("07912801214365f7" + hex(DELIVER))
                        .equals(hex((byte[]) rx[1])),
                "and its octets above 0x7f reach the platform intact");
        inbound(message("mt-1", 1, JoanSms.CONTENT_TYPE, mt,
                "<sip:ipsmgw@ims.example>"));
        reply = w.sent.poll(2, TimeUnit.SECONDS);
        check(reply != null && statusLine(reply).equals("SIP/2.0 200 OK")
                        && sink.received.poll(300, TimeUnit.MILLISECONDS)
                                == null,
                "a retransmission is answered again and delivered once");

        /* The platform stores it; our RP-ACK goes out as a MESSAGE. */
        JoanSms.acknowledge((Integer) rx[0], 0);
        byte[] ack = w.sent.poll(2, TimeUnit.SECONDS);
        String ackText = ack == null ? "" : latin1(ack);
        check(ackText.startsWith("MESSAGE sip:ipsmgw@ims.example SIP/2.0\r\n")
                        && ackText.contains("In-Reply-To: mt-1\r\n")
                        && ackText.contains(
                                "Content-Type: application/vnd.3gpp.sms\r\n")
                        && ackText.contains("Route: <sip:orig@scscf.ims.example;lr>\r\n")
                        && ackText.contains("Content-Length: 6\r\n\r\n")
                        && ackText.endsWith(latin1(hex("02 07 41 02 00 00"))),
                "the RP-ACK is a MESSAGE to the asserted gateway, routed "
                        + "like any request, with the binary body last");
        check(!ackText.contains("\r\nContact:"),
                "a standalone MESSAGE carries no Contact");
        /* Unanswered over UDP it is repeated, same transaction. */
        byte[] again = w.sent.poll(2, TimeUnit.SECONDS);
        check(again != null && Arrays.equals(ack, again),
                "with no response the same request is retransmitted");
        Thread.sleep(700);
        w.sent.clear();

        /* Without a P-Asserted-Identity the From is the way back. */
        w = ua();
        inbound(message("mt-2", 1, JoanSms.CONTENT_TYPE, mt, null));
        w.sent.poll(2, TimeUnit.SECONDS);
        rx = sink.received.poll(2, TimeUnit.SECONDS);
        JoanSms.acknowledge((Integer) rx[0], 0);
        ack = w.sent.poll(2, TimeUnit.SECONDS);
        check(ack != null && latin1(ack).startsWith(
                        "MESSAGE sip:smsc@ims.example SIP/2.0\r\n"),
                "with nothing asserted the RP-ACK goes to the From URI");
        Thread.sleep(1000);
        w.sent.clear();

        /* What we do not take. */
        w = ua();
        inbound(message("bad-1", 1, "text/plain", "hi".getBytes(), null));
        reply = w.sent.poll(2, TimeUnit.SECONDS);
        check(reply != null && statusLine(reply).startsWith("SIP/2.0 415")
                        && latin1(reply).contains(
                                "Accept: application/vnd.3gpp.sms\r\n"),
                "page-mode text is 415 and says what is accepted");
        inbound(message("bad-2", 1, "application/vnd.3gpp2.sms", mt, null));
        reply = w.sent.poll(2, TimeUnit.SECONDS);
        check(reply != null && statusLine(reply).startsWith("SIP/2.0 415")
                        && sink.received.isEmpty(),
                "the 3GPP2 format is 415, not parsed as 3GPP");
        inbound(message("bad-3", 1, JoanSms.CONTENT_TYPE,
                new byte[] {0x7f, 0x00}, null));
        reply = w.sent.poll(2, TimeUnit.SECONDS);
        check(reply != null && statusLine(reply).startsWith("SIP/2.0 400")
                        && sink.received.isEmpty(),
                "a body that is not a relay message is 400");

        /* Sending through the UA: 202, then the network's RP-ACK. */
        w = ua();
        final ByteWire sendWire = w;
        JoanSms.submit(31, 4, "+82101234567", SUBMIT);
        byte[] out = w.sent.poll(2, TimeUnit.SECONDS);
        String outText = out == null ? "" : latin1(out);
        check(outText.startsWith(
                        "MESSAGE sip:+82101234567@ims.example;user=phone SIP/2.0\r\n")
                        && outText.contains("CSeq: 1 MESSAGE\r\n")
                        && outText.contains("P-Preferred-Identity: <sip:joan@ims.example>\r\n")
                        && outText.contains("Allow: " + JoanSipBuilder.ALLOW
                                + ", MESSAGE\r\n")
                        && !outText.contains("In-Reply-To"),
                "a send is a MESSAGE to the service centre in our name");
        int bodyAt = outText.indexOf("\r\n\r\n") + 4;
        byte[] sentBody = Arrays.copyOfRange(out, bodyAt, out.length);
        check(sentBody[0] == 0 && hex(sentBody).endsWith(hex(SUBMIT))
                        && outText.contains("Content-Length: "
                                + sentBody.length + "\r\n"),
                "the body on the wire is the RP-DATA, byte for byte, and "
                        + "Content-Length counts it");
        String cid = JoanSipBuilder.header(outText, "Call-ID");
        inbound("SIP/2.0 202 Accepted\r\n"
                + "Via: " + JoanSipBuilder.header(outText, "Via") + "\r\n"
                + "From: " + JoanSipBuilder.header(outText, "From") + "\r\n"
                + "To: " + JoanSipBuilder.header(outText, "To") + ";tag=sc\r\n"
                + "Call-ID: " + cid + "\r\nCSeq: 1 MESSAGE\r\n"
                + "Content-Length: 0\r\n\r\n");
        check(sink.results.poll(1200, TimeUnit.MILLISECONDS) == null,
                "the 202 routes to the waiting send and reports nothing yet");
        inbound(message("net-ack", 1, JoanSms.CONTENT_TYPE,
                new byte[] {3, sentBody[1]}, "<sip:ipsmgw@ims.example>"));
        reply = sendWire.sent.poll(2, TimeUnit.SECONDS);
        int[] r = sink.results.poll(2, TimeUnit.SECONDS);
        check(reply != null && statusLine(reply).equals("SIP/2.0 200 OK")
                        && r != null && r[0] == 31 && r[1] == 4
                        && r[2] == JoanSms.SENT,
                "the network's RP-ACK is answered 200 and settles the send");

        /* A send nobody answers. */
        w = ua();
        JoanSms.submit(32, 5, "+82101234567", SUBMIT);
        r = sink.results.poll(4, TimeUnit.SECONDS);
        check(r != null && r[0] == 32 && r[2] == JoanSms.RETRY
                        && w.sent.size() == 2,
                "silence is a retry, after the request was repeated");

        /* Not registered. */
        w = ua();
        set("sReg", false);
        JoanSms.submit(33, 6, "+82101234567", SUBMIT);
        r = sink.results.poll(2, TimeUnit.SECONDS);
        check(r != null && r[2] == JoanSms.FALLBACK && w.sent.isEmpty(),
                "no registration: fallback, nothing transmitted");
        set("sReg", true);

        /* The REGISTER advertises it exactly when it is on. */
        check(JoanSipBuilder.allow().endsWith(", MESSAGE"),
                "MESSAGE is in Allow while SMS over IMS is on");
        JoanSipBuilder.setRegisterSmsIp(false);
        check(JoanSipBuilder.allow().equals(JoanSipBuilder.ALLOW),
                "and out of it when off");
        JoanSms.setEnabled(false);
        JoanSms.reset();
        JoanSipUa.sSmsWaitsMs = new int[] {500, 1000, 2000, 4000, 4000, 4000};
    }
}
