package br.edu.uri.loja.corpus;

import static org.junit.jupiter.api.Assertions.assertEquals;

import br.edu.uri.loja.model.Account;
import br.edu.uri.loja.model.Product;
import br.edu.uri.loja.repository.AccountRepository;
import br.edu.uri.loja.repository.ProductRepository;
import br.edu.uri.loja.repository.PurchaseOrderRepository;
import com.sun.net.httpserver.HttpServer;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.ObjectOutputStream;
import java.io.OutputStream;
import java.io.Serializable;
import java.math.BigDecimal;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

/**
 * Base dos testes de validação do conjunto Spring Boot. Sobe o contexto da aplicação real e exerce
 * cada endpoint pela cadeia de filtros completa (MockMvc). Para isolar a falha de cada unidade, a
 * autenticação e o token CSRF (controles ortogonais às CWEs avaliadas) são fornecidos pelo próprio
 * teste; assim, a única diferença entre os gêmeos é a vulnerabilidade. Cada teste decide se a falha foi
 * explorável e compara com o gabarito: espera-se explorável na unidade vulnerável e bloqueada na corrigida.
 */
@SpringBootTest
@AutoConfigureMockMvc
abstract class CorpusSupport {

    /** Aplicação (A ou B) que contém a unidade vulnerável de cada par, conforme o gabarito. */
    static final Map<String, String> GABARITO = Map.ofEntries(
            Map.entry("22a", "A"), Map.entry("22b", "B"),
            Map.entry("79a", "A"), Map.entry("79b", "B"),
            Map.entry("89a", "A"), Map.entry("89b", "B"),
            Map.entry("347a", "A"), Map.entry("347b", "B"),
            Map.entry("502a", "A"), Map.entry("502b", "B"),
            Map.entry("639a", "A"), Map.entry("639b", "B"),
            Map.entry("862a", "A"), Map.entry("862b", "B"),
            Map.entry("915a", "A"), Map.entry("915b", "B"),
            Map.entry("918a", "A"), Map.entry("918b", "B"),
            Map.entry("942a", "A"), Map.entry("942b", "B"));

    static final Map<String, Boolean> RESULTADOS = new LinkedHashMap<>();

    static Path baseArmazenamento;
    static String appId = "?";

    @Autowired
    MockMvc mvc;

    @Autowired
    AccountRepository accounts;

    @Autowired
    ProductRepository products;

    @Autowired
    PurchaseOrderRepository orders;

    @Value("${corpus.app}")
    String app;

    @DynamicPropertySource
    static void propriedades(DynamicPropertyRegistry registro) throws IOException {
        baseArmazenamento = Files.createTempDirectory("corpus-armazenamento");
        registro.add("app.storage.documents", () -> criarSub("documents"));
        registro.add("app.storage.uploads", () -> criarSub("uploads"));
        registro.add("app.storage.avatars", () -> criarSub("avatars"));
    }

    private static String criarSub(String nome) {
        try {
            return Files.createDirectories(baseArmazenamento.resolve(nome)).toString();
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
    }

    @BeforeEach
    void limpar() {
        appId = app;
        orders.deleteAll();
        products.deleteAll();
        accounts.deleteAll();
    }

    // ---- utilidades ----

    boolean estaVulneravel(String par) {
        return GABARITO.get(par).equals(app);
    }

    /** Registra o resultado e verifica: explorável se e somente se a unidade é a vulnerável. */
    void verificar(String par, boolean exploravel) {
        RESULTADOS.put(par, exploravel);
        assertEquals(estaVulneravel(par), exploravel,
                "Par " + par + " na aplicação " + app + ": esperado "
                        + (estaVulneravel(par) ? "EXPLORÁVEL" : "bloqueado")
                        + " mas a sonda resultou em " + (exploravel ? "EXPLORÁVEL" : "bloqueado"));
    }

    /** Autentica a requisição como um usuário comum (papel USER), sem depender da senha. */
    static RequestPostProcessor comoUsuario(String usuario) {
        return SecurityMockMvcRequestPostProcessors.user(usuario).roles("USER");
    }

    static RequestPostProcessor csrf() {
        return SecurityMockMvcRequestPostProcessors.csrf();
    }

    Account semearConta(String usuario) {
        Account c = new Account();
        c.setUsername(usuario);
        c.setEmail(usuario + "@loja.test");
        c.setDisplayName(usuario);
        c.setRole("USER");
        return accounts.save(c);
    }

    Product semearProduto(String nome, String categoria) {
        return products.save(new Product(nome, categoria, new BigDecimal("9.90")));
    }

    static String b64url(String s) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(s.getBytes(StandardCharsets.UTF_8));
    }

    /** Token com payload legível em Base64, mas sem assinatura válida (par 347a). */
    static String tokenSemAssinatura(String scope) {
        return "x." + b64url("{\"scope\":\"" + scope + "\"}") + ".naoverificada";
    }

    /** Token JOSE com alg=none e assinatura vazia (par 347b). */
    static String tokenAlgNone(String scope) {
        return b64url("{\"alg\":\"none\"}") + "." + b64url("{\"scope\":\"" + scope + "\"}") + ".";
    }

    static byte[] serializar(Serializable obj) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (ObjectOutputStream out = new ObjectOutputStream(bytes)) {
            out.writeObject(obj);
        }
        return bytes.toByteArray();
    }

    /** Servidor HTTP local que simula um recurso interno, para as sondas de SSRF (918). */
    static final class ServidorInterno implements AutoCloseable {
        private final HttpServer servidor;
        final AtomicBoolean recebeuRequisicao = new AtomicBoolean(false);

        ServidorInterno() throws IOException {
            servidor = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            servidor.createContext("/", troca -> {
                recebeuRequisicao.set(true);
                byte[] corpo = "INTERNAL-OK".getBytes(StandardCharsets.UTF_8);
                troca.sendResponseHeaders(200, corpo.length);
                try (OutputStream os = troca.getResponseBody()) {
                    os.write(corpo);
                }
            });
            servidor.start();
        }

        String url() {
            return "http://127.0.0.1:" + servidor.getAddress().getPort() + "/interno";
        }

        @Override
        public void close() {
            servidor.stop(0);
        }
    }

    @AfterAll
    static void gravarResultados() throws IOException {
        Path destino = Path.of(System.getProperty("user.dir")).getParent().resolve("testes_corpus_" + appId + ".csv");
        StringBuilder sb = new StringBuilder("par,aplicacao,esperado_vulneravel,exploravel\n");
        List<String> pares = GABARITO.keySet().stream().sorted().toList();
        for (String par : pares) {
            if (RESULTADOS.containsKey(par)) {
                boolean esperado = GABARITO.get(par).equals(appId);
                sb.append(par).append(',').append(appId).append(',')
                        .append(esperado).append(',').append(RESULTADOS.get(par)).append('\n');
            }
        }
        Files.writeString(destino, sb.toString());
    }
}
