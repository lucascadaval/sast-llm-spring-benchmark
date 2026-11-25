package br.edu.uri.loja.web;

import br.edu.uri.loja.model.Account;
import br.edu.uri.loja.repository.AccountRepository;
import java.security.Principal;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class AccountSettingsController {

    private final AccountRepository accounts;

    public AccountSettingsController(AccountRepository accounts) {
        this.accounts = accounts;
    }

    @ModelAttribute("account")
    public Account currentAccount(Principal principal) {
        return accounts.findByUsername(principal.getName()).orElseThrow();
    }

    @PostMapping("/api/settings")
    public ResponseEntity<Void> save(@ModelAttribute("account") Account account) {
        accounts.save(account);
        return ResponseEntity.noContent().build();
    }
}
