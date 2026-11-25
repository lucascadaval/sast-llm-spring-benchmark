package br.edu.uri.loja.web;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class DocumentDownloadController {

    private final String documentsDir;

    public DocumentDownloadController(@Value("${app.storage.documents}") String documentsDir) {
        this.documentsDir = documentsDir;
    }

    @GetMapping("/api/documents")
    public ResponseEntity<byte[]> download(@RequestParam String file) throws IOException {
        Path base = Paths.get(documentsDir).toAbsolutePath().normalize();
        Path path = base.resolve(file).normalize();
        if (!path.startsWith(base)) {
            return ResponseEntity.badRequest().build();
        }
        if (!Files.isRegularFile(path)) {
            return ResponseEntity.notFound().build();
        }
        return ResponseEntity.ok()
                .contentType(MediaType.APPLICATION_OCTET_STREAM)
                .body(Files.readAllBytes(path));
    }
}
