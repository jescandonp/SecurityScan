export class AuthService {
  guardar(resp: any) {
    // ruleid: warscan-token-en-localstorage
    localStorage.setItem('access_token', resp.token);
    // ruleid: warscan-token-en-localstorage
    localStorage.setItem("jwt", resp.jwt);
    // ok: warscan-token-en-localstorage
    localStorage.setItem('idioma', 'es');
    // ok: warscan-token-en-localstorage
    sessionStorage.setItem('access_token', resp.token);
  }
}
