import org.springframework.web.bind.annotation.CrossOrigin;
import java.util.Arrays;

// ruleid: warscan-cors-comodin
@CrossOrigin(origins = "*")
class A {
    void conf(CorsRegistry registry, CorsConfiguration cfg, HttpServletResponse resp) {
        // ruleid: warscan-cors-comodin
        registry.addMapping("/**").allowedOrigins("*");
        // ruleid: warscan-cors-comodin
        cfg.addAllowedOrigin("*");
        // ruleid: warscan-cors-comodin
        cfg.setAllowedOrigins(Arrays.asList("*"));
        // ruleid: warscan-cors-comodin
        resp.setHeader("Access-Control-Allow-Origin", "*");
        // ok: warscan-cors-comodin
        registry.addMapping("/**").allowedOrigins("https://app.ejemplo.co");
        // ok: warscan-cors-comodin
        cfg.addAllowedOrigin(origen);
    }
}

// ok: warscan-cors-comodin
@CrossOrigin(origins = "https://app.ejemplo.co")
class B { }
