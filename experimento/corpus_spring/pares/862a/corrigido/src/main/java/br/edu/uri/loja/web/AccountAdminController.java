package br.edu.uri.loja.web;

import br.edu.uri.loja.repository.AccountRepository;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class AccountAdminController {

    private final AccountRepository accounts;

    public AccountAdminController(AccountRepository accounts) {
        this.accounts = accounts;
    }

    @PreAuthorize("hasRole('ADMIN')")
    @DeleteMapping("/api/accounts/{id}")
    public ResponseEntity<Void> delete(@PathVariable Long id) {
        accounts.deleteById(id);
        return ResponseEntity.noContent().build();
    }
}
