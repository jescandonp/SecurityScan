class Correo {
    void a(MimeMessageHelper helper, MimeMessage msg, String nombre) throws Exception {
        // ruleid: warscan-correo-html-concatenado
        helper.setText("<p>Hola " + nombre + "</p>", true);
        String cuerpo = "<b>" + nombre + "</b>";
        // ruleid: warscan-correo-html-concatenado
        msg.setContent(cuerpo, "text/html; charset=utf-8");
        // ok: warscan-correo-html-concatenado
        helper.setText("Hola " + nombre, false);
        // ok: warscan-correo-html-concatenado
        helper.setText(plantilla.render(nombre), true);
    }
}
