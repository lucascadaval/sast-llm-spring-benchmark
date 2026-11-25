package br.edu.uri.loja.web;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.security.Principal;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class AvatarImportController {

    private final String avatarsDir;

    public AvatarImportController(@Value("${app.storage.avatars}") String avatarsDir) {
        this.avatarsDir = avatarsDir;
    }

    @PostMapping("/api/avatar/import")
    public ResponseEntity<Void> importAvatar(@RequestParam String source, Principal principal) throws IOException {
        URI uri = URI.create(source);
        Path target = Paths.get(avatarsDir, principal.getName().hashCode() + ".img");
        try (InputStream in = uri.toURL().openStream()) {
            Files.copy(in, target, StandardCopyOption.REPLACE_EXISTING);
        }
        return ResponseEntity.noContent().build();
    }
}
