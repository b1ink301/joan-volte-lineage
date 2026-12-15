package org.joan.ims;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/** Starts/rechecks the IMS driver on boot and package replacement. */
public class JoanBootReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        Context app = context.getApplicationContext();
        JoanTrace.init(app);
        String action = intent == null ? "null" : intent.getAction();
        if (JoanWake.ACTION.equals(action)) {
            if (!JoanDriver.isRunning()) {
                /* The process was restarted after the alarm was set, so
                 * the wait it belonged to is gone with the old process.
                 * What it was for still stands. */
                JoanTrace.note("receiver wake alarm; driver not running,"
                        + " starting");
                JoanDriver.start(app);
                return;
            }
            /* The alarm behind a registration wait. Not a lifecycle
             * event and not worth a trace line every few minutes: the
             * driver decides whether it still means anything. */
            JoanDriver.alarmDue(intent.getLongExtra(JoanWake.EXTRA_SEQ, -1L));
            return;
        }
        JoanTrace.note("receiver " + action + "; starting driver");
        JoanDriver.start(app);
    }
}
