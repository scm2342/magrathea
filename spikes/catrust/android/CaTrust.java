// The spike ca-trust on Android (plan 60 step a, plans/spikes/ca-trust.md): the trust manager of the platform, with the
// root in the CA store of the user, checks each leaf for its host (X509TrustManagerExtensions, the path of Chrome on
// Android). Run with app_process; the argument is the directory of the PKI with cases.txt.
import android.net.http.X509TrustManagerExtensions;
import java.io.BufferedReader;
import java.io.FileInputStream;
import java.io.FileReader;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

public class CaTrust {
    public static void main(String[] args) throws Exception {
        String dir = args[0];
        // An app gets the CA store of its user from ActivityThread (TrustedCertificateStore.setDefaultUserDirectory);
        // app_process has no ActivityThread, so the spike sets it, as for user 0.
        Class.forName("com.android.org.conscrypt.TrustedCertificateStore")
                .getMethod("setDefaultUserDirectory", java.io.File.class)
                .invoke(null, new java.io.File("/data/misc/user/0"));
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init((KeyStore) null);
        X509TrustManager tm = null;
        for (TrustManager t : tmf.getTrustManagers()) {
            if (t instanceof X509TrustManager) {
                tm = (X509TrustManager) t;
            }
        }
        X509TrustManagerExtensions ext = new X509TrustManagerExtensions(tm);
        X509Certificate root = (X509Certificate) cf.generateCertificate(new FileInputStream(dir + "/root.pem"));
        System.out.println("android   root in the store of the user: " + ext.isUserAddedCertificate(root));
        BufferedReader r = new BufferedReader(new FileReader(dir + "/cases.txt"));
        String line;
        while ((line = r.readLine()) != null) {
            String[] p = line.trim().split(" ");
            String name = p[0], host = p[2], want = p[3];
            X509Certificate leaf = (X509Certificate) cf.generateCertificate(new FileInputStream(dir + "/" + name + ".pem"));
            String got = "accept", detail = "";
            try {
                ext.checkServerTrusted(new X509Certificate[] {leaf}, "ECDHE_ECDSA", host);
            } catch (Exception e) {
                got = "refuse";
                detail = e.toString();
            }
            String mark = got.equals(want) ? "PASS" : "FAIL";
            if (detail.length() > 160) {
                detail = detail.substring(0, 160);
            }
            System.out.println(String.format("android   %s %-11s want=%-6s got=%-6s %s", mark, name, want, got, detail));
        }
    }
}
