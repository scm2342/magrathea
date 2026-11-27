package io.github.scm2342.magrathea.spike;

import android.content.Intent;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import android.util.Log;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;

// The VpnService of the spike: a TUN with the overlay address and network, then Nebula in the Go core with its
// file descriptor. The configuration comes from the assets (the emulator test makes the certificates).
public class SpikeVpn extends VpnService {
    private static final String TAG = "MagratheaSpike";

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        new Thread(() -> {
            try {
                String config = asset("config.yml");
                String mode = intent != null && intent.getStringExtra("mode") != null ? intent.getStringExtra("mode") : "split";
                Builder b = new Builder()
                        .setSession("magrathea-spike")
                        .addAddress("10.99.0.2", 24)
                        .addRoute("10.99.0.0", 24)
                        .setMtu(1300);
                if (mode.equals("full")) {
                    // The exit node (plan 10): the default route into the tunnel. The sockets of this app (the Nebula
                    // UDP socket) do not use the VPN: no routing loop. Nebula has no hook for protect().
                    b.addRoute("0.0.0.0", 0);
                    b.addDisallowedApplication(getPackageName());
                }
                ParcelFileDescriptor tun = b.establish();
                Log.i(TAG, "vpn mode " + mode);
                core.Core.start(tun.detachFd(), config);
                Log.i(TAG, "nebula started");
            } catch (Exception e) {
                Log.e(TAG, "start failed", e);
            }
        }).start();
        return START_STICKY;
    }

    private String asset(String name) throws Exception {
        try (InputStream in = getAssets().open(name)) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] b = new byte[4096];
            int n;
            while ((n = in.read(b)) > 0) {
                out.write(b, 0, n);
            }
            return out.toString("UTF-8");
        }
    }
}
