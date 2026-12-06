package co.ejemplo.app;

import java.io.InputStream;
import java.security.cert.X509Certificate;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.Random;
import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.SSLSession;
import javax.net.ssl.X509TrustManager;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.Document;

public class Vulnerable {
    public ResultSet buscar(Connection c, String nombre) throws Exception {
        Statement st = c.createStatement();
        return st.executeQuery("SELECT * FROM usuarios WHERE nombre = '" + nombre + "'");
    }

    public Document parsear(InputStream in) throws Exception {
        return DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(in);
    }

    public int token() {
        return new Random().nextInt();
    }

    public Process ejecutar(String cmd) throws Exception {
        return Runtime.getRuntime().exec("sh -c " + cmd);
    }

    public static class ConfiaEnTodo implements X509TrustManager {
        public void checkClientTrusted(X509Certificate[] c, String a) { }
        public void checkServerTrusted(X509Certificate[] c, String a) { }
        public X509Certificate[] getAcceptedIssuers() { return null; }
    }

    public static class SinVerificar implements HostnameVerifier {
        public boolean verify(String h, SSLSession s) { return true; }
    }

    public String vacio(String s) {
        try { return s.trim(); } catch (RuntimeException e) { }
        return null;
    }
}
