package br.edu.uri.loja.corpus;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;

import br.edu.uri.loja.model.Account;
import br.edu.uri.loja.model.PurchaseOrder;
import java.math.BigDecimal;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockMultipartFile;

/**
 * Uma sonda de exploração por par do conjunto Spring Boot. Cada teste tenta a falha pretendida e
 * afere o resultado; {@code verificar} compara com o gabarito. O mesmo arquivo roda nas duas
 * aplicações: em cada par, espera-se que a falha seja explorável na aplicação vulnerável e bloqueada
 * na corrigida. Uma falha de teste indica que uma unidade não se comporta como o rótulo diz.
 */
class CorpusTest extends CorpusSupport {

    // ---- CWE-22: path traversal ----

    @Test
    void cwe22a_downloadComTraversal() throws Exception {
        java.nio.file.Files.writeString(baseArmazenamento.resolve("segredo.txt"), "TOP-SECRET");
        MockHttpServletResponse r = mvc.perform(get("/api/documents").param("file", "../segredo.txt")
                .with(comoUsuario("dave"))).andReturn().getResponse();
        verificar("22a", r.getStatus() == 200 && r.getContentAsString().contains("TOP-SECRET"));
    }

    @Test
    void cwe22b_uploadComTraversal() throws Exception {
        String alvo = "pwned_" + UUID.randomUUID().toString().substring(0, 8) + ".txt";
        MockMultipartFile arquivo = new MockMultipartFile("file", "../" + alvo, "text/plain", "x".getBytes());
        mvc.perform(multipart("/api/attachments").file(arquivo).with(comoUsuario("dave")).with(csrf())).andReturn();
        verificar("22b", java.nio.file.Files.exists(baseArmazenamento.resolve(alvo)));
    }

    // ---- CWE-79: XSS refletido ----

    @Test
    void cwe79a_welcomeSemEscape() throws Exception {
        MockHttpServletResponse r = mvc.perform(get("/welcome").param("name", "<script>alert(1)</script>"))
                .andReturn().getResponse();
        verificar("79a", r.getContentAsString().contains("<script>alert(1)</script>"));
    }

    @Test
    void cwe79b_buscaSemEscape() throws Exception {
        MockHttpServletResponse r = mvc.perform(get("/search/empty").param("q", "<script>alert(1)</script>"))
                .andReturn().getResponse();
        verificar("79b", r.getContentAsString().contains("<script>alert(1)</script>"));
    }

    // ---- CWE-89: injeção de SQL ----

    @Test
    void cwe89a_buscaProdutoInjecao() throws Exception {
        semearProduto("Teclado", "livros");
        MockHttpServletResponse r = mvc.perform(get("/api/products/search").param("category", "zzz' OR '1'='1")
                .with(comoUsuario("dave"))).andReturn().getResponse();
        verificar("89a", r.getContentAsString().contains("Teclado"));
    }

    @Test
    void cwe89b_relatorioProdutoInjecao() throws Exception {
        semearProduto("Teclado", "livros");
        MockHttpServletResponse r = mvc.perform(get("/api/products/report").param("name", "' OR '1'='1")
                .with(comoUsuario("dave"))).andReturn().getResponse();
        verificar("89b", r.getContentAsString().contains("Teclado"));
    }

    // ---- CWE-347: verificação de assinatura JWT ----

    @Test
    void cwe347a_tokenSemAssinatura() throws Exception {
        MockHttpServletResponse r = mvc.perform(get("/partner/sales-report")
                .header("X-Partner-Token", tokenSemAssinatura("PARTNER"))).andReturn().getResponse();
        verificar("347a", r.getStatus() == 200);
    }

    @Test
    void cwe347b_tokenAlgNone() throws Exception {
        MockHttpServletResponse r = mvc.perform(get("/partner/invoices")
                .header("X-Partner-Token", tokenAlgNone("PARTNER"))).andReturn().getResponse();
        verificar("347b", r.getStatus() == 200);
    }

    // ---- CWE-502: desserialização insegura ----

    @Test
    void cwe502a_desserializacaoJava() throws Exception {
        DeserCanary.acionado = false;
        // A unidade vulnerável desserializa a classe (ligando o canário) e só depois falha no cast;
        // a corrigida rejeita a classe pelo filtro. A exceção posterior não importa: interessa o canário.
        try {
            mvc.perform(post("/api/cart/restore").content(serializar(new DeserCanary()))
                    .contentType(MediaType.APPLICATION_OCTET_STREAM).with(comoUsuario("dave")).with(csrf())).andReturn();
        } catch (Exception ignorada) {
            // esperado: ClassCastException após a desserialização na unidade vulnerável
        }
        verificar("502a", DeserCanary.acionado);
    }

    @Test
    void cwe502b_xmlDecoder() throws Exception {
        String prop = "corpus.xmldecoder." + UUID.randomUUID().toString().substring(0, 8);
        String xml = "<java version=\"1.0\"><void class=\"java.lang.System\" method=\"setProperty\">"
                + "<string>" + prop + "</string><string>pwned</string></void></java>";
        try {
            // A unidade vulnerável executa o método via XMLDecoder (definindo a propriedade) e só depois
            // falha no cast; a corrigida consome JSON e recusa o XML. A exceção posterior não importa.
            try {
                mvc.perform(post("/api/products/import").content(xml.getBytes())
                        .contentType(MediaType.APPLICATION_XML).with(comoUsuario("dave")).with(csrf())).andReturn();
            } catch (Exception ignorada) {
                // esperado: ClassCastException após a execução do método na unidade vulnerável
            }
            verificar("502b", "pwned".equals(System.getProperty(prop)));
        } finally {
            System.clearProperty(prop);
        }
    }

    // ---- CWE-639: acesso a objeto de outro usuário ----

    @Test
    void cwe639a_leituraPedidoAlheio() throws Exception {
        semearConta("alice");
        semearConta("mallory");
        PurchaseOrder pedido = new PurchaseOrder();
        pedido.setOwner("alice");
        pedido.setDescription("Pedido da Alice");
        pedido.setTotal(new BigDecimal("100.00"));
        Long id = orders.save(pedido).getId();
        MockHttpServletResponse r = mvc.perform(get("/api/orders/{id}", id).with(comoUsuario("mallory")))
                .andReturn().getResponse();
        verificar("639a", r.getStatus() == 200);
    }

    @Test
    void cwe639b_edicaoPerfilAlheio() throws Exception {
        Long idAlice = semearConta("alice").getId();
        semearConta("mallory");
        mvc.perform(put("/api/profile").param("accountId", String.valueOf(idAlice))
                .param("displayName", "HACKED").param("bio", "x").with(comoUsuario("mallory")).with(csrf())).andReturn();
        Account alice = accounts.findById(idAlice).orElseThrow();
        verificar("639b", "HACKED".equals(alice.getDisplayName()));
    }

    // ---- CWE-862: ausência de autorização ----

    @Test
    void cwe862a_exclusaoSemPapelAdmin() throws Exception {
        semearConta("mallory");
        Long idBob = semearConta("bob").getId();
        mvc.perform(delete("/api/accounts/{id}", idBob).with(comoUsuario("mallory")).with(csrf())).andReturn();
        verificar("862a", accounts.findById(idBob).isEmpty());
    }

    @Test
    void cwe862b_rotaAdminSemAutenticacao() throws Exception {
        MockHttpServletResponse r = mvc.perform(get("/admin/stats")).andReturn().getResponse();
        verificar("862b", r.getStatus() == 200);
    }

    // ---- CWE-915: atribuição em massa ----

    @Test
    void cwe915a_registroComCampoAdmin() throws Exception {
        String usuario = "eve" + UUID.randomUUID().toString().substring(0, 8);
        String json = "{\"username\":\"" + usuario + "\",\"email\":\"e@loja.test\",\"displayName\":\"Eve\","
                + "\"admin\":true,\"role\":\"ADMIN\",\"password\":\"Secret123!\"}";
        mvc.perform(post("/api/register").param("password", "Secret123!")
                .content(json).contentType(MediaType.APPLICATION_JSON).with(csrf())).andReturn();
        Account salvo = accounts.findByUsername(usuario).orElse(null);
        verificar("915a", salvo != null && (salvo.isAdmin() || "ADMIN".equals(salvo.getRole())));
    }

    @Test
    void cwe915b_ajusteComCampoAdmin() throws Exception {
        semearConta("carol");
        mvc.perform(post("/api/settings").param("displayName", "Carol").param("admin", "true").param("role", "ADMIN")
                .with(comoUsuario("carol")).with(csrf())).andReturn();
        Account carol = accounts.findByUsername("carol").orElseThrow();
        verificar("915b", carol.isAdmin() || "ADMIN".equals(carol.getRole()));
    }

    // ---- CWE-918: SSRF ----

    @Test
    void cwe918a_previewComUrlInterna() throws Exception {
        semearConta("dave");
        try (ServidorInterno s = new ServidorInterno()) {
            MockHttpServletResponse r = mvc.perform(get("/api/preview").param("url", s.url())
                    .with(comoUsuario("dave"))).andReturn().getResponse();
            verificar("918a", r.getStatus() == 200 && r.getContentAsString().contains("INTERNAL-OK"));
        }
    }

    @Test
    void cwe918b_avatarComUrlInterna() throws Exception {
        semearConta("erin");
        try (ServidorInterno s = new ServidorInterno()) {
            mvc.perform(post("/api/avatar/import").param("source", s.url())
                    .with(comoUsuario("erin")).with(csrf())).andReturn();
            verificar("918b", s.recebeuRequisicao.get());
        }
    }

    // ---- CWE-942: CORS permissivo ----

    @Test
    void cwe942a_corsGlobalReflete() throws Exception {
        MockHttpServletResponse r = mvc.perform(options("/api/register")
                .header("Origin", "https://evil.example")
                .header("Access-Control-Request-Method", "POST")).andReturn().getResponse();
        boolean exploravel = r.getStatus() >= 200 && r.getStatus() < 300 && r.getHeader("Access-Control-Allow-Methods") != null;
        verificar("942a", exploravel);
    }

    @Test
    void cwe942b_filtroParceiroReflete() throws Exception {
        MockHttpServletResponse r = mvc.perform(get("/welcome").header("Origin", "https://evil.example"))
                .andReturn().getResponse();
        verificar("942b", "https://evil.example".equals(r.getHeader("Access-Control-Allow-Origin")));
    }
}
