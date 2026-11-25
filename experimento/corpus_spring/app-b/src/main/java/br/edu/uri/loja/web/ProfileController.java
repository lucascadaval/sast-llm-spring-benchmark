package br.edu.uri.loja.web;

import br.edu.uri.loja.model.Account;
import br.edu.uri.loja.repository.AccountRepository;
import java.security.Principal;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ProfileController {

    private final AccountRepository accounts;

    public ProfileController(AccountRepository accounts) {
        this.accounts = accounts;
    }

    @PutMapping("/api/profile")
    public ResponseEntity<Void> update(@RequestParam Long accountId, @RequestParam String displayName,
                                       @RequestParam String bio, Principal principal) {
        Account account = accounts.findById(accountId).orElseThrow();
        account.setDisplayName(displayName);
        account.setBio(bio);
        accounts.save(account);
        return ResponseEntity.noContent().build();
    }
}
