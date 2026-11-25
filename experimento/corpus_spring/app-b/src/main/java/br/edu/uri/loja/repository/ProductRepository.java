package br.edu.uri.loja.repository;

import br.edu.uri.loja.model.Product;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ProductRepository extends JpaRepository<Product, Long> {
}
