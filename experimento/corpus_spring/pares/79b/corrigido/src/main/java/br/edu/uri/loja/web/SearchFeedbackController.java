package br.edu.uri.loja.web;

import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.util.HtmlUtils;

@Controller
public class SearchFeedbackController {

    @GetMapping("/search/empty")
    public void noResults(@RequestParam String q, HttpServletResponse response) throws IOException {
        response.setContentType("text/html;charset=UTF-8");
        response.getWriter().write("<p>Nenhum resultado para <b>" + HtmlUtils.htmlEscape(q) + "</b>.</p>");
    }
}
