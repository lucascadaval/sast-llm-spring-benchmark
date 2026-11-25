package br.edu.uri.loja.web;

import java.io.IOException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Map;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

@RestController
public class AttachmentUploadController {

    private final String uploadsDir;

    public AttachmentUploadController(@Value("${app.storage.uploads}") String uploadsDir) {
        this.uploadsDir = uploadsDir;
    }

    @PostMapping("/api/attachments")
    public Map<String, String> upload(@RequestParam("file") MultipartFile file) throws IOException {
        String storedName = UUID.randomUUID().toString();
        Path target = Paths.get(uploadsDir, storedName);
        file.transferTo(target);
        return Map.of("stored", storedName);
    }
}
