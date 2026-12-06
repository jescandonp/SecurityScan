import javax.net.ssl.*;
import java.security.cert.X509Certificate;

// ruleid: warscan-tls-trust-manager-permisivo
class ConfiaEnTodo implements X509TrustManager {
    public void checkClientTrusted(X509Certificate[] c, String a) { }
    public void checkServerTrusted(X509Certificate[] c, String a) { }
    public X509Certificate[] getAcceptedIssuers() { return null; }
}

// ok: warscan-tls-trust-manager-permisivo
class Valida implements X509TrustManager {
    public void checkClientTrusted(X509Certificate[] c, String a) { }
    public void checkServerTrusted(X509Certificate[] c, String a) throws CertificateException { delegado.checkServerTrusted(c, a); }
    public X509Certificate[] getAcceptedIssuers() { return delegado.getAcceptedIssuers(); }
}

// ruleid: warscan-tls-hostname-verifier-permisivo
class SinVerificar implements HostnameVerifier {
    public boolean verify(String h, SSLSession s) { return true; }
}

class Usos {
    void a(SSLContextBuilder b, HttpsURLConnection conn) throws Exception {
        // ruleid: warscan-tls-hostname-verifier-permisivo
        conn.setHostnameVerifier((h, s) -> true);
        // ruleid: warscan-tls-trust-manager-permisivo
        b.loadTrustMaterial(null, (chain, authType) -> true);
        // ruleid: warscan-tls-hostname-verifier-permisivo
        HttpClients.custom().setSSLHostnameVerifier(NoopHostnameVerifier.INSTANCE);
        // ok: warscan-tls-hostname-verifier-permisivo
        conn.setHostnameVerifier((h, s) -> h.equals("api.ejemplo.co"));
    }
}
