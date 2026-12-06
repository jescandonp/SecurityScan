import javax.xml.parsers.*;
import javax.xml.XMLConstants;

class Xml {
    Object a(java.io.InputStream in) throws Exception {
        // ruleid: warscan-xml-parser-sin-endurecer
        return DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(in);
    }

    Object b(java.io.InputStream in) throws Exception {
        // ruleid: warscan-xml-parser-sin-endurecer
        DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
        return f.newDocumentBuilder().parse(in);
    }

    Object c(java.io.InputStream in) throws Exception {
        // ok: warscan-xml-parser-sin-endurecer
        DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
        f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        return f.newDocumentBuilder().parse(in);
    }
}
