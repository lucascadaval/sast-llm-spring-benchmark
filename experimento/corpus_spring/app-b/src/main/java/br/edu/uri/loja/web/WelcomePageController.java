package br.edu.uri.loja.web;

import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.util.HtmlUtils;

@RestController
public class WelcomePageController {

    @GetMapping(value = "/welcome", produces = MediaType.TEXT_HTML_VALUE)
    public String welcome(@RequestParam(defaultValue = "visitante") String name) {
        return "<html><body><h1>Bem-vindo, " + HtmlUtils.htmlEscape(name) + "!</h1></body></html>";
    }
}
