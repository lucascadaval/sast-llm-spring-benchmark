package br.edu.uri.loja.web;

import br.edu.uri.loja.model.Product;
import br.edu.uri.loja.repository.ProductRepository;
import java.beans.XMLDecoder;
import java.io.ByteArrayInputStream;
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

    @PostMapping(value = "/api/products/import", consumes = MediaType.APPLICATION_XML_VALUE)
    public Product importProduct(@RequestBody byte[] document) {
        try (XMLDecoder decoder = new XMLDecoder(new ByteArrayInputStream(document))) {
            Product product = (Product) decoder.readObject();
            return products.save(product);
        }
    }
}
