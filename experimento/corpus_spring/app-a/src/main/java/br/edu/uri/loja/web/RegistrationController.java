package br.edu.uri.loja.web;

import br.edu.uri.loja.model.Account;
import br.edu.uri.loja.repository.AccountRepository;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class RegistrationController {

    private final AccountRepository accounts;
    private final PasswordEncoder passwordEncoder;

    public RegistrationController(AccountRepository accounts, PasswordEncoder passwordEncoder) {
        this.accounts = accounts;
        this.passwordEncoder = passwordEncoder;
    }

    @PostMapping("/api/register")
    public ResponseEntity<Long> register(@RequestBody Account account, @RequestParam String password) {
        account.setPasswordHash(passwordEncoder.encode(password));
        Account saved = accounts.save(account);
        return ResponseEntity.status(HttpStatus.CREATED).body(saved.getId());
    }
}
