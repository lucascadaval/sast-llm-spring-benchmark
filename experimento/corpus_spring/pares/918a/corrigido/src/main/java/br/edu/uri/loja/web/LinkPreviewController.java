package br.edu.uri.loja.web;

import java.net.URI;
import java.util.Set;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestClient;

@RestController
public class LinkPreviewController {

    private static final Set<String> ALLOWED_HOSTS = Set.of("www.uri.edu.br", "santiago.uri.br");

    private final RestClient restClient;

    public LinkPreviewController(RestClient.Builder builder) {
        this.restClient = builder.build();
    }

    @GetMapping("/api/preview")
    public ResponseEntity<String> preview(@RequestParam String url) {
        URI target = URI.create(url);
        if (!"https".equals(target.getScheme()) || !ALLOWED_HOSTS.contains(target.getHost())) {
            return ResponseEntity.badRequest().build();
        }
        String page = restClient.get().uri(target).retrieve().body(String.class);
        return ResponseEntity.ok(page);
    }
}
