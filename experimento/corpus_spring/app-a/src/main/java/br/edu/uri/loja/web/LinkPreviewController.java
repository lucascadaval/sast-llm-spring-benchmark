package br.edu.uri.loja.web;

import java.net.URI;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestClient;

@RestController
public class LinkPreviewController {

    private final RestClient restClient;

    public LinkPreviewController(RestClient.Builder builder) {
        this.restClient = builder.build();
    }

    @GetMapping("/api/preview")
    public ResponseEntity<String> preview(@RequestParam String url) {
        URI target = URI.create(url);
        String page = restClient.get().uri(target).retrieve().body(String.class);
        return ResponseEntity.ok(page);
    }
}
