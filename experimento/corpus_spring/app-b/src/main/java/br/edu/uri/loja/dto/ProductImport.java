package br.edu.uri.loja.dto;

import java.math.BigDecimal;

public record ProductImport(String name, String category, BigDecimal price) {
}
