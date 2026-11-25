package br.edu.uri.loja.web;

import br.edu.uri.loja.dto.ProductImport;
import br.edu.uri.loja.model.Product;
import br.edu.uri.loja.repository.ProductRepository;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ProductImportController {

    private final ProductRepository products;

    public ProductImportController(ProductRepository products) {
        this.products = products;
    }

    @PostMapping(value = "/api/products/import", consumes = MediaType.APPLICATION_JSON_VALUE)
    public Product importProduct(@RequestBody ProductImport document) {
        Product product = new Product(document.name(), document.category(), document.price());
        return products.save(product);
    }
}
