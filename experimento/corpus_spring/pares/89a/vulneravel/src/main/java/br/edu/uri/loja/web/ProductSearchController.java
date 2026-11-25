package br.edu.uri.loja.web;

import java.util.List;
import java.util.Map;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ProductSearchController {

    private final JdbcTemplate jdbc;

    public ProductSearchController(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @GetMapping("/api/products/search")
    public List<Map<String, Object>> search(@RequestParam String category) {
        String sql = "SELECT id, name, price FROM product WHERE category = '" + category + "' ORDER BY name";
        return jdbc.queryForList(sql);
    }
}
