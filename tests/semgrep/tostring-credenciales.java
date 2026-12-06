class Usuario {
    private String login;
    private String password;

    public String toString() {
        // ruleid: warscan-tostring-credenciales
        return "Usuario[login=" + login + ", password=" + password + "]";
    }
}

class Otro {
    private String login;
    private String password;

    public String toString() {
        // ok: warscan-tostring-credenciales
        return "Otro[login=" + login + "]";
    }
}

@Data
class Dto {
    private String usuario;
    // ruleid: warscan-tostring-credenciales
    private String clave;
    @ToString.Exclude
    // ok: warscan-tostring-credenciales
    private String token;
}
