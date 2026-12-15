package org.joan.ims;

import android.app.AlarmManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.os.PowerManager;
import android.os.SystemClock;

/**
 * Keeps the registration's clock honest while the handset sleeps.
 *
 * <p>The driver waits with {@code Thread.sleep}, and a sleeping thread's
 * clock stops when the CPU suspends. With the screen off a refresh due
 * eight minutes after registering ran thirty-eight minutes late
 * (2026-12-14, SK Telecom: registered 17:30:47 for 600 s, refreshed
 * 18:17:14), so the binding had been gone from the network for thirty-six
 * minutes while Android was still told it was there. On a network with a
 * circuit-switched side that
 * costs incoming VoLTE calls. On one without -- LG U+ has no other way
 * to deliver a call or a text -- it costs all of them.
 *
 * <p>So every wait that ends in a REGISTER also arms an alarm for the
 * same moment. The alarm does no work itself: it holds the CPU awake for
 * a bounded time and interrupts the sleep, and the driver's loop does
 * what it would have done had the clock kept running. The lock is let go
 * when the loop next goes to sleep, and by its own timeout if it never
 * does.
 *
 * <p>Both permissions this needs are {@code normal}: WAKE_LOCK and
 * USE_EXACT_ALARM. Neither is privileged, so neither needs an entry in
 * the privapp allowlist, and neither can turn a missing entry into a
 * handset that does not boot. Everything here fails soft for the same
 * reason -- without the alarm the stack behaves as it did before.
 */
final class JoanWake {
    static final String ACTION = "org.joan.ims.action.WAKE";
    static final String EXTRA_SEQ = "seq";

    private static volatile Context sApp;
    private static PowerManager.WakeLock sLock;
    /** How the alarm was last set, so the trace says it once. */
    private static volatile String sHow = "";

    private JoanWake() {}

    static void init(Context app) {
        sApp = app;
    }

    private static Intent intent(Context app) {
        return new Intent(ACTION).setClass(app, JoanBootReceiver.class);
    }

    private static void said(String how) {
        if (!how.equals(sHow)) {
            sHow = how;
            JoanTrace.note("wake alarm=" + how);
        }
    }

    /** Arm the alarm that ends sleep {@code seq}, {@code delayMs} from now. */
    static void arm(Context app, long delayMs, long seq) {
        try {
            AlarmManager am = app.getSystemService(AlarmManager.class);
            if (am == null) {
                said("unavailable(no service)");
                return;
            }
            PendingIntent pi = PendingIntent.getBroadcast(app, 0,
                    intent(app).putExtra(EXTRA_SEQ, seq),
                    PendingIntent.FLAG_UPDATE_CURRENT
                            | PendingIntent.FLAG_IMMUTABLE);
            long at = SystemClock.elapsedRealtime() + Math.max(0L, delayMs);
            try {
                am.setExactAndAllowWhileIdle(
                        AlarmManager.ELAPSED_REALTIME_WAKEUP, at, pi);
                said("exact");
            } catch (SecurityException e) {
                /* No exact-alarm right on this platform level. Late by
                 * the batching window is still far better than late by
                 * however long the handset stays asleep. */
                am.setAndAllowWhileIdle(
                        AlarmManager.ELAPSED_REALTIME_WAKEUP, at, pi);
                said("inexact");
            }
        } catch (Throwable t) {
            said("unavailable(" + t.getClass().getSimpleName() + ")");
        }
    }

    /** Withdraw the alarm; the sleep it was for is over. */
    static void disarm(Context app) {
        try {
            AlarmManager am = app.getSystemService(AlarmManager.class);
            PendingIntent pi = PendingIntent.getBroadcast(app, 0, intent(app),
                    PendingIntent.FLAG_NO_CREATE
                            | PendingIntent.FLAG_IMMUTABLE);
            if (am != null && pi != null) {
                am.cancel(pi);
            }
        } catch (Throwable ignored) {
            // nothing armed, or nothing to cancel it with
        }
    }

    /** Keep the CPU awake for at most {@code ms}, for a REGISTER. */
    static void hold(long ms) {
        Context app = sApp;
        if (app == null) {
            return;
        }
        try {
            synchronized (JoanWake.class) {
                if (sLock == null) {
                    PowerManager pm =
                            app.getSystemService(PowerManager.class);
                    if (pm == null) {
                        return;
                    }
                    sLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK,
                            "joan:register");
                    /* Not counted: one timed acquire replaces the last,
                     * and a single release always lets go. */
                    sLock.setReferenceCounted(false);
                }
                sLock.acquire(ms);
            }
        } catch (Throwable ignored) {
            // without it the alarm still wakes the CPU, only more briefly
        }
    }

    /** The work a wake-up was for is done. */
    static void release() {
        try {
            synchronized (JoanWake.class) {
                if (sLock != null && sLock.isHeld()) {
                    sLock.release();
                }
            }
        } catch (Throwable ignored) {
            // already released by its timeout
        }
    }
}
