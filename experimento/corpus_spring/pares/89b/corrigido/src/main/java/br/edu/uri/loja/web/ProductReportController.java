package br.edu.uri.loja.web;

import br.edu.uri.loja.model.Product;
import jakarta.persistence.EntityManager;
import java.util.List;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ProductReportController {

    private final EntityManager entityManager;

    public ProductReportController(EntityManager entityManager) {
        this.entityManager = entityManager;
    }

    @GetMapping("/api/products/report")
    public List<Product> report(@RequestParam String name) {
        return entityManager
                .createQuery("SELECT p FROM Product p WHERE p.name LIKE :name", Product.class)
                .setParameter("name", "%" + name + "%")
                .getResultList();
    }
}
