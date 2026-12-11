package org.joan.ims;

import android.content.Context;
import android.telephony.SmsManager;
import android.telephony.ims.stub.ImsSmsImplBase;
import android.util.Log;

/**
 * The platform's side of SMS over IMS: what ImsSmsDispatcher in
 * com.android.phone talks to.
 *
 * <p>Only glue. The exchange itself is {@link JoanSms}, which is
 * host-testable and this is not.
 *
 * <p>The platform hands over a finished transfer-layer PDU and wants one
 * back; segmentation, alphabets and the user-data header are all its
 * business. Nothing in this class reads a PDU beyond the two octets it
 * has to.
 */
final class JoanSmsImpl extends ImsSmsImplBase implements JoanSms.Sink {
    private static final String TAG = "JoanIms";
    private static final String FORMAT_3GPP = "3gpp";
    /** SmsManager.RESULT_ERROR_GENERIC_FAILURE. */
    private static final int REASON_GENERIC = 1;

    private final Context app;

    JoanSmsImpl(Context app) {
        this.app = app.getApplicationContext();
        JoanSms.setWire(new JoanSms.Wire() {
            @Override
            public int send(String requestUri, byte[] body,
                            String inReplyTo) {
                return JoanSipUa.sendSms(requestUri, body, inReplyTo);
            }

            @Override
            public String realm() {
                return JoanSipUa.homeRealm();
            }
        });
        JoanSms.setSink(this);
    }

    @Override
    public String getSmsFormat() {
        return FORMAT_3GPP;
    }

    @Override
    public void onReady() {
        JoanTrace.note("sms impl ready enabled=" + JoanSms.enabled());
    }

    @Override
    public void sendSms(int token, int messageRef, String format,
                        String smsc, boolean isRetry, byte[] pdu) {
        if (!FORMAT_3GPP.equals(format) || pdu == null || pdu.length < 2) {
            JoanTrace.note("sms mo refused format=" + format);
            sendResult(token, messageRef, JoanSms.FALLBACK, -1);
            return;
        }
        byte[] tpdu = pdu.clone();
        if ((tpdu[0] & 0x03) == 0x01) {
            /* SMS-SUBMIT: TP-MR is the second octet (TS 23.040 9.2.2.2)
             * and has to be the reference the platform tracks this text
             * by, or a status report for it matches nothing. */
            tpdu[1] = (byte) messageRef;
        }
        String centre = JoanSms.smscFromPlatform(smsc);
        if (centre == null) {
            centre = JoanSms.smscFromRil(cardSmsc());
        }
        JoanTrace.note("sms mo submit len=" + tpdu.length + " retry="
                + isRetry + " smsc=" + (centre == null ? "none" : "yes"));
        JoanSms.submit(token, messageRef, centre, tpdu);
    }

    /** The service-centre number the card holds (EF_SMSP), or null. */
    private String cardSmsc() {
        try {
            SmsManager sm = app.getSystemService(SmsManager.class);
            return sm == null ? null : sm.getSmscAddress();
        } catch (Throwable t) {
            JoanTrace.note("sms smsc read " + t.getClass().getSimpleName());
            return null;
        }
    }

    @Override
    public void acknowledgeSms(int token, int messageRef, int result) {
        JoanSms.acknowledge(token, causeFor(result));
    }

    @Override
    public void acknowledgeSmsReport(int token, int messageRef, int result) {
        JoanSms.acknowledge(token, result == STATUS_REPORT_STATUS_OK
                ? 0 : JoanSmsRp.CAUSE_PROTOCOL_ERROR);
    }

    private static int causeFor(int deliverStatus) {
        switch (deliverStatus) {
            case DELIVER_STATUS_OK:
                return 0;
            case DELIVER_STATUS_ERROR_NO_MEMORY:
                return JoanSmsRp.CAUSE_MEMORY_EXCEEDED;
            case DELIVER_STATUS_ERROR_REQUEST_NOT_SUPPORTED:
                return JoanSmsRp.CAUSE_INVALID_MESSAGE;
            default:
                return JoanSmsRp.CAUSE_PROTOCOL_ERROR;
        }
    }

    /* --- JoanSms.Sink ---------------------------------------------- */

    @Override
    public void sendResult(int token, int tpRef, int outcome, int rpCause) {
        try {
            if (outcome == JoanSms.SENT) {
                onSendSmsResultSuccess(token, tpRef);
                return;
            }
            int status = outcome == JoanSms.RETRY ? SEND_STATUS_ERROR_RETRY
                    : outcome == JoanSms.FALLBACK ? SEND_STATUS_ERROR_FALLBACK
                    : SEND_STATUS_ERROR;
            onSendSmsResultError(token, tpRef, status, REASON_GENERIC,
                    rpCause < 0 ? RESULT_NO_NETWORK_ERROR : rpCause);
        } catch (Throwable t) {
            /* No listener, or the phone process went away. The platform
             * times the send out on its own; nothing useful to add. */
            Log.w(TAG, "sms result " + t.getClass().getSimpleName());
            JoanTrace.note("sms result " + t.getClass().getSimpleName());
        }
    }

    @Override
    public boolean received(int token, byte[] pdu, boolean statusReport) {
        try {
            if (statusReport) {
                onSmsStatusReportReceived(token, FORMAT_3GPP, pdu);
            } else {
                onSmsReceived(token, FORMAT_3GPP, pdu);
            }
            return true;
        } catch (Throwable t) {
            /* Thrown when the platform has no listener attached. The
             * caller answers the network with a temporary failure, so the
             * service centre keeps the text and tries again. */
            Log.w(TAG, "sms deliver " + t.getClass().getSimpleName());
            return false;
        }
    }
}
