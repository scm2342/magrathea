package io.github.scm2342.magrathea.spike;

import android.app.Activity;
import android.content.Intent;
import android.net.VpnService;
import android.os.Bundle;
import android.util.Log;

// Starts the VpnService. The emulator test permits the VPN beforehand (appops ACTIVATE_VPN), so prepare()
// returns null and no dialog appears.
public class MainActivity extends Activity {
    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        Intent consent = VpnService.prepare(this);
        if (consent != null) {
            Log.i("MagratheaSpike", "VPN consent necessary");
            startActivityForResult(consent, 0);
            return;
        }
        startService(new Intent(this, SpikeVpn.class).putExtra("mode", getIntent().getStringExtra("mode")));
    }

    @Override
    protected void onActivityResult(int request, int result, Intent data) {
        if (result == RESULT_OK) {
            startService(new Intent(this, SpikeVpn.class).putExtra("mode", getIntent().getStringExtra("mode")));
        }
    }
}
